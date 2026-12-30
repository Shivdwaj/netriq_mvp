from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
import math
from typing import Dict, Any, Union
from pydantic import BaseModel, ConfigDict, model_validator
from backend.auth.roles import Capabilities, PERMISSION_MATRIX, get_request_role
from backend.auth.permissions import require_permission
from backend.services.predict_service import predict_service, ExplanationNotFoundError, ExplanationFailedError
from backend.ai.contracts import PredictionResult, ExplanationResult
from backend.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/prediction", tags=["prediction"])


class ManualFeatureInput(BaseModel):
    """Validated bounded flat feature dictionary for manual inference testing."""
    model_config = ConfigDict(extra="allow")

    @model_validator(mode="after")
    def _validate_feature_bounds(self):
        extras = self.model_extra or {}
        if len(extras) > 128:
            raise ValueError("Feature payload exceeds maximum of 128 keys.")
        for k, v in extras.items():
            if not isinstance(k, str) or len(k) > 128:
                raise ValueError("Invalid feature key.")
            if isinstance(v, bool):
                continue
            if isinstance(v, float):
                if not math.isfinite(v):
                    raise ValueError(f"Non-finite numeric value for feature '{k}'.")
            elif not isinstance(v, (int, str, type(None))):
                raise ValueError(f"Unsupported value type for feature '{k}'.")
        return self


@router.post("/test", response_model=PredictionResult, dependencies=[Depends(require_permission(Capabilities.MANAGE_SETTINGS))], summary="Run manual inference on raw features")
async def test_prediction(payload: ManualFeatureInput, req: Request):
    """
    Runs the full supervised + anomaly + fusion pipeline on the supplied feature dict.
    Persists a PredictionRecord scoped to caller tenant for later on-demand explanation.
    Returns prediction_id in response header X-Prediction-Id for use with /explain.
    """
    try:
        auth_user = getattr(req.state, "user", None)
        tenant_id = auth_user.get("tenant_id", "default") if isinstance(auth_user, dict) else "default"
        features = dict(payload.model_extra or {})
        result, _, prediction_id = await predict_service.predict_manual(
            role=get_request_role(req), features=features, tenant_id=tenant_id
        )
        response = JSONResponse(content=result.model_dump(mode="json"))
        if prediction_id:
            response.headers["X-Prediction-Id"] = prediction_id
        return response
    except Exception as e:
        logger.error(f"Manual inference failed: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Manual prediction failed")


@router.get("/performance", dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))], summary="Real-time AI performance metrics, model architecture, and live benchmark")
async def get_performance(req: Request):
    """
    Returns real-time model telemetry, active model architectures,
    and a live micro-benchmark measuring actual packet-to-verdict latency.
    """
    try:
        data = await predict_service.get_ai_performance()
        return data
    except Exception as e:
        logger.error(f"Failed to fetch AI performance: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve AI performance metrics",
        )


@router.get("/{prediction_id}/explain", response_model=ExplanationResult, dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))], summary="On-demand SHAP or deviation explainability for a stored prediction")
async def explain_prediction(prediction_id: str, req: Request):
    """
    Returns per-feature attribution for a previously stored prediction.

    LATENCY NOTE: This endpoint is deliberately lazy/on-demand and NOT part of the
    ≤15ms prediction hot path. SHAP TreeExplainer may take 50–200ms. This is acceptable
    for a user-triggered dashboard request.

    Routes through predict_service → ExplainabilityEngine (never calls ai/ or database/ directly).
    - fusion_source in {supervised, agreement} → SHAP TreeExplainer (explanation_source='shap')
    - fusion_source == unsupervised           → deviation z-score  (explanation_source='deviation')
    """
    try:
        auth_user = getattr(req.state, "user", None)
        tenant_id = auth_user.get("tenant_id", "default") if isinstance(auth_user, dict) else "default"
        result = await predict_service.explain_prediction(prediction_id, tenant_id=tenant_id)
        
        # Server-side Data Security: If role lacks VIEW_RAW_LOGS (e.g. Viewer),
        # sanitize raw exact numeric feature values before emitting over the wire.
        role = get_request_role(req)
        if Capabilities.VIEW_RAW_LOGS not in PERMISSION_MATRIX.get(role, []):
            sanitized_features = []
            for feat in result.top_features:
                sanitized_feat = feat.model_copy()
                sanitized_feat.value = None
                sanitized_features.append(sanitized_feat)
            result.top_features = sanitized_features

        return result
    except PermissionError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(e),
        )
    except ExplanationNotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e),
        )
    except ExplanationFailedError as e:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(e),
        )
    except Exception as e:
        logger.error(f"Explain prediction failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Explanation generation failed",
        )
