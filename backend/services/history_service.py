from typing import List, Dict, Any, Optional
from backend.utils.logger import get_logger
from backend.auth.roles import Role
from backend.database.collections import threats_repo

logger = get_logger(__name__)

class HistoryService:
    async def search_raw_logs(
        self,
        role: Role,
        severity: str = None,
        search: str = None,
        ip: str = None,
        src_ip: str = None,
        dst_ip: str = None,
        start_time: float = None,
        end_time: float = None,
        tenant_id: str = None,
        limit: int = 50,
        skip: int = 0,
    ) -> List[Dict[str, Any]]:
        """Structured query engine for historical threat/alert logs without raw DB filter syntax."""
        is_targeted = bool(src_ip) or bool(dst_ip) or bool(ip) or bool(search)
        if role == Role.VIEWER and not is_targeted:
            logger.warning("Viewer role attempted to access bulk raw logs. Denied at service layer.")
            return []

        try:
            docs = await threats_repo.search_logs(
                severity=severity,
                search=search,
                ip=ip,
                src_ip=src_ip,
                dst_ip=dst_ip,
                start_time=start_time,
                end_time=end_time,
                tenant_id=tenant_id,
                limit=limit,
                skip=skip,
            )
            return self._postprocess_logs(role, docs)
        except Exception as e:
            logger.error(f"Failed to search raw logs: {e}")
            return []

    def _postprocess_logs(self, role: Role, docs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        try:
            from backend.services.dns_resolver import dns_resolver
            for doc in docs:
                if not doc.get("sni"):
                    resolved = (
                        (dns_resolver.get_domain(doc.get("dst_ip")) if not dns_resolver.is_private_ip(doc.get("dst_ip")) else None)
                        or (dns_resolver.get_domain(doc.get("src_ip")) if not dns_resolver.is_private_ip(doc.get("src_ip")) else None)
                    )
                    if resolved:
                        doc["sni"] = resolved
                        doc["domain"] = resolved
                if not doc.get("src_domain") and not dns_resolver.is_private_ip(doc.get("src_ip")):
                    doc["src_domain"] = dns_resolver.get_domain(doc.get("src_ip"))
        except Exception:
            pass

        if role == Role.VIEWER:
            sanitized = []
            for doc in docs:
                sanitized.append({
                    "id": doc.get("id"),
                    "timestamp": doc.get("timestamp"),
                    "src_ip": doc.get("src_ip"),
                    "dst_ip": doc.get("dst_ip"),
                    "src_port": doc.get("src_port", 0),
                    "dst_port": doc.get("dst_port", 0),
                    "protocol": doc.get("protocol", "TCP"),
                    "sni": doc.get("sni"),
                    "src_domain": doc.get("src_domain"),
                    "prediction": doc.get("prediction", "BENIGN"),
                    "confidence": doc.get("confidence", 0.0),
                    "severity": doc.get("severity", "LOW"),
                    "action": doc.get("action", "NOTIFY"),
                    "action_taken": doc.get("action", "NOTIFY"),
                    "is_anomaly": doc.get("is_anomaly", False),
                    "is_internal": doc.get("is_internal", False),
                    "raw_data": None,
                })
            return sanitized

        return docs

    async def get_raw_logs(
        self,
        role: Role,
        filters: Dict[str, Any],
        limit: int = 50,
        skip: int = 0,
        tenant_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Query engine for raw logs and historical threats.
        Defense in Depth:
        - Bulk queries (no src_ip): Viewers are denied (returns []).
        - Targeted Device Trail (src_ip specified): Viewers can view connection metadata, but raw_data and internal telemetry are stripped.
        - Admin & Analyst receive full log details.
        """
        scoped_filters = dict(filters or {})
        if tenant_id and tenant_id != "global":
            scoped_filters["tenant_id"] = tenant_id
        is_targeted_device_query = bool(scoped_filters.get("src_ip")) or bool(scoped_filters.get("dst_ip")) or bool(scoped_filters.get("$or"))

        if role == Role.VIEWER and not is_targeted_device_query:
            logger.warning("Viewer role attempted to access bulk raw logs. Denied at service layer.")
            return []

        try:
            sort_order = [("timestamp", -1)]
            docs = await threats_repo.list(
                filter_query=scoped_filters,
                limit=limit,
                skip=skip,
                sort_by=sort_order
            )
            return self._postprocess_logs(role, docs)
        except Exception as e:
            logger.error(f"Failed to fetch raw logs: {e}")
            return []

history_service = HistoryService()
