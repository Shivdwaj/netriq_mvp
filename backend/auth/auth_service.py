import asyncio
import hashlib
import os
import secrets
import time
import uuid
from collections import defaultdict
from typing import Dict, Any, Optional

from backend.utils.logger import get_logger
from backend.auth.exceptions import (
    InvalidCredentialsError,
    AccountLockedError,
    TokenExpiredError,
    InvalidTokenError,
)
from backend.auth.password import verify_password, hash_password, validate_password_policy
from backend.auth.totp import generate_totp_secret, verify_totp_code_with_step, build_otpauth_uri
from backend.auth.jwt_handler import (
    create_access_token,
    create_refresh_token,
    verify_token,
)
from backend.auth.roles import Role
from backend.config.security import (
    RevocationStatus,
    check_jti_revocation,
    is_production_env,
    revoke_jti,
)
from backend.database.collections import settings_repo, users_repo

logger = get_logger(__name__)
_USER_OP_LOCKS: Dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
_INFLIGHT_REFRESHES: Dict[str, int] = defaultdict(int)

# Configurable lockout settings
LOGIN_MAX_ATTEMPTS = int(os.getenv("LOGIN_MAX_ATTEMPTS", "5"))
LOGIN_LOCKOUT_MINUTES = int(os.getenv("LOGIN_LOCKOUT_MINUTES", "15"))

class MfaRequiredError(InvalidCredentialsError):
    """Raised when an MFA-enrolled user completes password auth without supplying a TOTP code."""
    pass


class InvalidMfaCodeError(InvalidCredentialsError):
    """Raised when an MFA-enrolled user supplies an invalid TOTP verification code."""
    pass


_DUMMY_BCRYPT_HASH = hash_password("DummyConstantTime!2026#Guard")


class AuthService:
    """
    Orchestrates authentication flows: login, logout, refresh, register.
    Owns all business logic for authentication.
    Note: Token extraction from HTTP headers is handled separately by middleware/auth.py.
    """
    async def seed_initial_users(self):
        """
        Seeds initial administrator if configured via explicit environment variable.
        Never uses hardcoded default passwords in production.
        If NETRIQ_INIT_ADMIN_PASSWORD is provided, creates the initial admin.
        In test mode (TESTING=true or ENV=test or NETRIQ_ALLOW_DEMO_SEED=true), seeds test accounts.
        """
        try:
            admin_users = await users_repo.list({"role": Role.ADMIN.value}, limit=1)
            if admin_users:
                return  # Admin already initialized

            init_admin_pwd = os.getenv("NETRIQ_INIT_ADMIN_PASSWORD")
            init_admin_email = os.getenv("NETRIQ_INIT_ADMIN_EMAIL", "admin@netriq.local")
            is_testing = os.getenv("TESTING", "").lower() == "true" or os.getenv("ENV", "").lower() == "test"
            allow_demo = os.getenv("NETRIQ_ALLOW_DEMO_SEED", "").lower() in ("true", "1")

            if allow_demo or is_testing:
                test_pwd = os.getenv("NETRIQ_TEST_ADMIN_PASSWORD", "AdminPassword123!")
                analyst_pwd = os.getenv("NETRIQ_TEST_ANALYST_PASSWORD", "AnalystPassword123!")
                logger.info("[AuthService] Seeding test and demo accounts (admin and analyst)...")
                await self.register_user("system", "admin@netriq.local", test_pwd, Role.ADMIN, username="admin", tenant_id="default")
                existing_analyst = await users_repo.list({"email": "analyst@netriq.local"}, limit=1)
                if not existing_analyst:
                    await self.register_user("system", "analyst@netriq.local", analyst_pwd, Role.ANALYST, username="analyst", tenant_id="default")
            elif init_admin_pwd:
                init_tenant = os.getenv("NETRIQ_INIT_ADMIN_TENANT", "default")
                logger.info(f"[AuthService] Initializing administrator account '{init_admin_email}' from environment.")
                await self.register_user("system_init", init_admin_email, init_admin_pwd, Role.ADMIN, username="admin", tenant_id=init_tenant)
                try:
                    await settings_repo.create(
                        {
                            "id": "system_setup",
                            "key": "system_setup",
                            "value": {"setup_completed": True, "completed_by": "system_init", "completed_at": time.time()},
                            "updated_at": time.time(),
                        }
                    )
                except Exception:
                    pass
            else:
                logger.info("[AuthService] No administrator exists and NETRIQ_INIT_ADMIN_PASSWORD not set. First-time setup required via POST /api/v1/auth/setup.")
        except Exception as e:
            logger.warning(f"[AuthService] User seed warning: {e}")

    @staticmethod
    def _hash_token(token: str) -> str:
        """SHA-256 hash a token before storing — never store raw tokens in DB."""
        return hashlib.sha256(token.encode()).hexdigest()

    async def login(self, email: str, password: str, mfa_code: Optional[str] = None) -> Dict[str, Any]:
        """Validates credentials, enforces lockout & optional TOTP MFA, issues tokens."""
        # 1. Fetch user by email, username, or local domain alias
        domain_alias = f"{email}@netriq.local" if "@" not in email else email
        query = {"$or": [{"email": email}, {"username": email}, {"email": domain_alias}]}
        users_res = users_repo.list(query, limit=1)
        if asyncio.iscoroutine(users_res) or hasattr(users_res, "__await__"):
            users = await users_res
        else:
            users = users_res
        if not users:
            # Constant-cost dummy check to mitigate account-existence timing side-channel
            verify_password(password, _DUMMY_BCRYPT_HASH)
            raise InvalidCredentialsError("Invalid email or password.")
            
        user = users[0]
        user_id = user["id"]

        # 1b. Reject disabled/deactivated accounts uniformly
        if user.get("is_active") is False or str(user.get("status", "active")).lower() in ("disabled", "inactive", "suspended", "revoked"):
            verify_password(password, _DUMMY_BCRYPT_HASH)
            logger.warning(f"Login attempt on disabled account: {email}")
            raise InvalidCredentialsError("Invalid email or password.")

        # 2. Check Lockout Status
        now = time.time()
        locked_until = user.get("locked_until", 0)
        if locked_until > now:
            remaining_mins = int((locked_until - now) / 60)
            logger.warning(f"Login attempt on locked account: {email}")
            raise AccountLockedError(f"Account locked. Try again in {remaining_mins} minutes.")
            
        # 3. Verify Password
        if not verify_password(password, user.get("hashed_password", "")):
            await self._record_failed_auth_attempt(user_id=user_id, email=email, user=user, now=now)
            raise InvalidCredentialsError("Invalid email or password.")
            
        # 3b. Enforce TOTP MFA when enabled on user profile (with lockout + step-replay protection)
        matched_login_step: Optional[int] = None
        if bool(user.get("mfa_enabled")) and user.get("mfa_secret"):
            if not (mfa_code or "").strip():
                raise MfaRequiredError("MFA verification code required.")
            mfa_ok, matched_step = verify_totp_code_with_step(str(user["mfa_secret"]), mfa_code)
            last_step = user.get("last_login_totp_step")
            if not mfa_ok or (last_step is not None and matched_step <= int(last_step)):
                await self._record_failed_auth_attempt(user_id=user_id, email=email, user=user, now=now)
                logger.warning(f"Invalid or replayed MFA verification code for user: {email}")
                raise InvalidMfaCodeError("Invalid MFA verification code.")
            matched_login_step = matched_step

        # 4. Success: Reset lockout counters and record anti-replay TOTP step
        post_login_updates: Dict[str, Any] = {}
        if user.get("failed_login_attempts", 0) > 0 or user.get("locked_until", 0) > 0:
            post_login_updates["failed_login_attempts"] = 0
            post_login_updates["locked_until"] = 0
        if matched_login_step is not None:
            post_login_updates["last_login_totp_step"] = matched_login_step
        if post_login_updates:
            await users_repo.update(user_id, post_login_updates)
            
        # 5. Issue Tokens (with persisted tenant_id and token_version)
        role = user.get("role", Role.VIEWER.value)
        tenant_id = (user.get("tenant_id") or "").strip()
        if not tenant_id:
            if is_production_env():
                raise InvalidCredentialsError("Account missing tenant assignment.")
            tenant_id = "default"
        token_version = int(user.get("token_version", 0))
        access_token = create_access_token(user_id, role, tenant_id=tenant_id, token_version=token_version)
        refresh_token = create_refresh_token(user_id, token_version=token_version)
        
        # Store hashed refresh token for revocation — never store plaintext
        await users_repo.update(user_id, {"active_refresh_token_hash": self._hash_token(refresh_token)})
        
        logger.info(f"Successful login for user: {email}")
        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "role": role,
            "tenant_id": tenant_id,
            "mfa_enabled": bool(user.get("mfa_enabled", False)),
        }

    async def _record_failed_auth_attempt(
        self,
        *,
        user_id: str,
        email: str,
        user: Dict[str, Any],
        now: float,
    ) -> None:
        """Atomically increments failed auth/MFA counter and enforces account lockout."""
        lockout_secs = LOGIN_LOCKOUT_MINUTES * 60
        from backend.database.postgres.connection import PostgresManager

        if PostgresManager.is_connected():
            from sqlalchemy import case, update
            from backend.database.postgres.models import UserModel

            async with PostgresManager.session() as sess:
                new_count_expr = UserModel.failed_login_attempts + 1
                stmt = (
                    update(UserModel)
                    .where(UserModel.id == user_id)
                    .values(
                        failed_login_attempts=new_count_expr,
                        locked_until=case(
                            (new_count_expr >= LOGIN_MAX_ATTEMPTS, now + lockout_secs),
                            else_=UserModel.locked_until,
                        ),
                        updated_at=now,
                    )
                    .returning(UserModel.failed_login_attempts)
                )
                res = await sess.execute(stmt)
                failed_attempts = int(res.scalar_one_or_none() or 1)
                await sess.commit()
            if failed_attempts >= LOGIN_MAX_ATTEMPTS:
                logger.warning(f"Account {email} locked due to too many failed attempts.")
        else:
            async with _USER_OP_LOCKS[user_id]:
                get_res = users_repo.get(user_id)
                fresh_res = (await get_res) if (asyncio.iscoroutine(get_res) or hasattr(get_res, "__await__")) else get_res
                fresh_user = fresh_res if isinstance(fresh_res, dict) else user
                failed_attempts = int(fresh_user.get("failed_login_attempts", 0)) + 1
                updates: Dict[str, Any] = {"failed_login_attempts": failed_attempts}
                if failed_attempts >= LOGIN_MAX_ATTEMPTS:
                    updates["locked_until"] = now + lockout_secs
                    logger.warning(f"Account {email} locked due to too many failed attempts.")
                upd_res = users_repo.update(user_id, updates)
                if asyncio.iscoroutine(upd_res) or hasattr(upd_res, "__await__"):
                    await upd_res

    async def setup_mfa(self, user_id: str) -> Dict[str, str]:
        """Generates a pending TOTP secret & otpauth URI when MFA is not yet enabled."""
        user = await users_repo.get(user_id)
        if not user:
            raise InvalidCredentialsError("User not found.")
        if bool(user.get("mfa_enabled")) and user.get("mfa_secret"):
            raise InvalidCredentialsError("MFA is already enabled. Disable active MFA before re-enrolling.")
        secret = generate_totp_secret()
        await users_repo.update(user_id, {"pending_mfa_secret": secret})
        account_label = user.get("email") or user.get("username") or user_id
        return {
            "secret": secret,
            "otpauth_uri": build_otpauth_uri(secret, str(account_label), issuer="NetrIQ"),
            "issuer": "NetrIQ",
        }

    async def enable_mfa(self, user_id: str, code: str) -> bool:
        """Confirms enrollment code against pending_mfa_secret and activates TOTP MFA."""
        user = await users_repo.get(user_id)
        if not user:
            raise InvalidCredentialsError("User not found.")
        if bool(user.get("mfa_enabled")) and user.get("mfa_secret"):
            raise InvalidCredentialsError("MFA is already enabled. Disable active MFA before re-enrolling.")
        pending_secret = user.get("pending_mfa_secret")
        if not pending_secret:
            raise InvalidCredentialsError("No pending MFA setup found. Start MFA setup first.")
        matched, _ = verify_totp_code_with_step(str(pending_secret), code)
        if not matched:
            await self._record_failed_auth_attempt(
                user_id=user_id,
                email=str(user.get("email") or user_id),
                user=user,
                now=time.time(),
            )
            raise InvalidMfaCodeError("Invalid MFA verification code.")
        await users_repo.update(
            user_id,
            {
                "mfa_enabled": True,
                "mfa_secret": pending_secret,
            },
            null_fields=["pending_mfa_secret"],
        )
        logger.info(f"[AuthService] TOTP MFA enabled for user {user_id}")
        return True

    async def disable_mfa(self, user_id: str, password: str, code: str) -> bool:
        """Disables TOTP MFA after verifying both account password and active TOTP code."""
        user = await users_repo.get(user_id)
        if not user:
            raise InvalidCredentialsError("User not found.")
        now = time.time()
        if not verify_password(password, user.get("hashed_password", "")):
            await self._record_failed_auth_attempt(
                user_id=user_id,
                email=str(user.get("email") or user_id),
                user=user,
                now=now,
            )
            raise InvalidCredentialsError("Current password is invalid.")
        if bool(user.get("mfa_enabled")) and user.get("mfa_secret"):
            matched, _ = verify_totp_code_with_step(str(user["mfa_secret"]), code)
            if not matched:
                await self._record_failed_auth_attempt(
                    user_id=user_id,
                    email=str(user.get("email") or user_id),
                    user=user,
                    now=now,
                )
                raise InvalidMfaCodeError("Invalid MFA verification code.")
        await users_repo.update(
            user_id,
            {"mfa_enabled": False},
            null_fields=["mfa_secret", "pending_mfa_secret"],
        )
        logger.info(f"[AuthService] TOTP MFA disabled for user {user_id}")
        return True

    async def register_user(
        self,
        admin_user_id: str,
        email: str,
        raw_password: str,
        role: Role,
        username: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> str:
        """Admin only endpoint to create users with persisted tenant_id and active session version."""
        # Policy validation
        validate_password_policy(raw_password)

        resolved_tenant = (tenant_id or "").strip()
        if not resolved_tenant:
            if is_production_env():
                raise InvalidCredentialsError("Cannot register production user without an explicit tenant_id.")
            resolved_tenant = "default"
        
        # Check if email exists
        existing = await users_repo.list({"email": email}, limit=1)
        if existing:
            from backend.utils.exceptions import DuplicateKeyError
            raise DuplicateKeyError("Email already registered.")
            
        uname_val = username or email.split("@")[0]
        new_user = {
            "email": email,
            "username": uname_val,
            "hashed_password": hash_password(raw_password),
            "role": role.value,
            "tenant_id": resolved_tenant,
            "status": "active",
            "is_active": True,
            "token_version": 0,
            "failed_login_attempts": 0,
            "locked_until": 0,
            "created_by": admin_user_id,
            "created_at": time.time()
        }
        
        user_id = await users_repo.create(new_user)
        logger.info(f"New user registered: {email} (tenant={resolved_tenant}) with role {role.value} by Admin {admin_user_id}")
        return user_id

    async def refresh_token(self, old_refresh_token: str) -> Dict[str, str]:
        """Validates refresh token, issues new access token & rotates refresh token."""
        # 1. Verify token signature, expiry, and revocation status
        try:
            payload = verify_token(old_refresh_token, expected_type="refresh")
        except (TokenExpiredError, InvalidTokenError) as e:
            logger.warning("Attempt to refresh with invalid/expired token.")
            raise e
            
        user_id = payload.get("sub")
        if not user_id:
            raise InvalidTokenError("Refresh token missing subject (user_id).")

        # 2 & 3. Validate and rotate refresh token atomically (CAS against active_refresh_token_hash)
        # Track active in-flight refresh execution so simultaneous legitimate requests do not
        # trigger false reuse family-revocation, while sequential replays revoke atomically.
        presented_hash = self._hash_token(old_refresh_token)
        from backend.database.postgres.connection import PostgresManager
        from backend.database.redis_store import RedisManager

        saw_inflight = _INFLIGHT_REFRESHES.get(presented_hash, 0) > 0
        inflight_redis_key = f"refresh:inflight:{presented_hash}"
        inflight_owner = uuid.uuid4().hex
        claimed_inflight_redis = False
        if not saw_inflight and RedisManager.is_connected() and RedisManager.client is not None:
            claimed = await RedisManager.check_and_set_idempotency(
                inflight_redis_key, ttl_seconds=10, value=inflight_owner
            )
            if claimed is False:
                saw_inflight = True
            elif claimed is True:
                claimed_inflight_redis = True

        _INFLIGHT_REFRESHES[presented_hash] += 1
        try:
            refresh_jti = payload.get("jti")
            if refresh_jti:
                rev_status = await check_jti_revocation(str(refresh_jti))
                if rev_status != RevocationStatus.NOT_REVOKED:
                    raise InvalidTokenError("Refresh token has been revoked or revocation store unavailable.")
            async with _USER_OP_LOCKS[user_id]:
                get_res = users_repo.get(user_id)
                user = (await get_res) if (asyncio.iscoroutine(get_res) or hasattr(get_res, "__await__")) else get_res
                if (
                    not user
                    or user.get("is_active") is False
                    or str(user.get("status", "active")).lower() in ("disabled", "inactive", "suspended", "revoked")
                ):
                    raise InvalidTokenError("User is inactive or deleted.")

                role = user.get("role", Role.VIEWER.value)
                tenant_id = (user.get("tenant_id") or "").strip()
                if not tenant_id:
                    if is_production_env():
                        raise InvalidTokenError("User account missing tenant assignment.")
                    tenant_id = "default"
                token_version = int(user.get("token_version", 0))
                if "tv" in payload and int(payload.get("tv", 0)) != token_version:
                    raise InvalidTokenError("Refresh token version invalidated.")

                new_access_token = create_access_token(user_id, role, tenant_id=tenant_id, token_version=token_version)
                new_refresh_token = create_refresh_token(user_id, token_version=token_version)
                new_hash = self._hash_token(new_refresh_token)

                if PostgresManager.is_connected():
                    from sqlalchemy import select, update
                    from backend.database.postgres.models import UserModel

                    async with PostgresManager.session() as sess:
                        cas_res = await sess.execute(
                            update(UserModel)
                            .where(
                                UserModel.id == user_id,
                                UserModel.active_refresh_token_hash == presented_hash,
                            )
                            .values(
                                active_refresh_token_hash=new_hash,
                                updated_at=time.time(),
                            )
                        )
                        if (cas_res.rowcount or 0) != 1:
                            if saw_inflight:
                                await sess.rollback()
                                logger.info(
                                    f"Concurrent simultaneous refresh ignored for user {user_id} without revoking winning session."
                                )
                                raise InvalidTokenError("Concurrent refresh already processed; use the rotated token.")
                            obj = (
                                await sess.execute(
                                    select(UserModel).where(UserModel.id == user_id).with_for_update()
                                )
                            ).scalar_one_or_none()
                            if obj is not None:
                                meta = dict(obj.extra_metadata or {})
                                meta["token_version"] = int(meta.get("token_version", token_version)) + 1
                                obj.active_refresh_token_hash = None
                                obj.extra_metadata = meta
                                obj.updated_at = time.time()
                            await sess.commit()
                            logger.critical(
                                f"Token rotation CAS conflict for user {user_id}. Strict replay revocation applied "
                                f"(distributed Redis in-flight coordinator active={bool(RedisManager.is_connected() and RedisManager.client is not None)})."
                            )
                            raise InvalidTokenError("Compromised refresh token detected. Please login again.")
                        await sess.commit()
                else:
                    stored_hash = user.get("active_refresh_token_hash")
                    if stored_hash != presented_hash:
                        if saw_inflight:
                            logger.info(
                                f"Concurrent simultaneous refresh ignored for user {user_id} without revoking winning session."
                            )
                            raise InvalidTokenError("Concurrent refresh already processed; use the rotated token.")
                        logger.critical(f"Token rotation anomaly detected for user {user_id}. Revoking sessions.")
                        next_tv = token_version + 1
                        await users_repo.update(user_id, {"active_refresh_token_hash": None, "token_version": next_tv})
                        raise InvalidTokenError("Compromised refresh token detected. Please login again.")
                    await users_repo.update(user_id, {"active_refresh_token_hash": new_hash})
        finally:
            remaining = _INFLIGHT_REFRESHES.get(presented_hash, 1) - 1
            if remaining <= 0:
                _INFLIGHT_REFRESHES.pop(presented_hash, None)
            else:
                _INFLIGHT_REFRESHES[presented_hash] = remaining
            if claimed_inflight_redis:
                await RedisManager.release_if_owner(inflight_redis_key, inflight_owner)
        
        logger.info(f"Token refreshed successfully for user: {user_id}")
        return {
            "access_token": new_access_token,
            "refresh_token": new_refresh_token,
            "token_type": "bearer",
            "tenant_id": tenant_id,
        }

    async def logout(
        self,
        user_id: str,
        access_jti: Optional[str] = None,
        refresh_jti: Optional[str] = None,
    ) -> bool:
        """
        Invalidates both active refresh token and all issued access/WebSocket sessions immediately.
        Returns False if durable JTI revocation or session version update fails.
        """
        try:
            if access_jti:
                jti_ok = await revoke_jti(access_jti)
                if not jti_ok:
                    logger.error(f"[AuthService] Global access JTI revocation failed during logout for {user_id}.")
                    return False
            if refresh_jti:
                rjti_ok = await revoke_jti(refresh_jti)
                if not rjti_ok:
                    logger.error(f"[AuthService] Global refresh JTI revocation failed during logout for {user_id}.")
                    return False
            user = await users_repo.get(user_id)
            next_tv = (int(user.get("token_version", 0)) + 1) if user else 1
            await users_repo.update(
                user_id,
                {"token_version": next_tv},
                null_fields=["active_refresh_token_hash"],
            )
            try:
                from backend.websocket.manager import manager as ws_manager
                await ws_manager.force_disconnect_user(
                    user_id=user_id,
                    tenant_id=(user.get("tenant_id") if user else None),
                    reason="User logged out",
                )
            except Exception:
                pass
            logger.info(f"User logged out successfully: {user_id}")
            return True
        except Exception as e:
            logger.error(f"Error during logout for user {user_id}: {e}")
            return False

    async def revoke_user_sessions(self, user_id: str, *, disable: Optional[bool] = None, new_role: Optional[Role] = None) -> None:
        """Immediately revokes all existing access, refresh, and WebSocket sessions."""
        user = await users_repo.get(user_id)
        if not user:
            return
        updates: Dict[str, Any] = {
            "token_version": int(user.get("token_version", 0)) + 1,
        }
        if disable is True:
            updates["is_active"] = False
            updates["status"] = "disabled"
        elif disable is False:
            updates["is_active"] = True
            updates["status"] = "active"
        if new_role is not None:
            updates["role"] = new_role.value
        await users_repo.update(user_id, updates, null_fields=["active_refresh_token_hash"])
        try:
            from backend.websocket.manager import manager as ws_manager
            await ws_manager.force_disconnect_user(
                user_id=user_id,
                tenant_id=user.get("tenant_id"),
                reason="Account sessions revoked",
            )
        except Exception:
            pass
