from typing import Any, Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, StrictBool, StrictStr


app = FastAPI()


WORKSPACE = "prod-nuc1n5"

REQUIRED_LABELS = {
    "owner": "student-0leot",
    "environment": "production",
    "cost_center": "cc-a9p4",
}

ALLOWED_BACKENDS = {
    "gcs",
    "s3",
    "azurerm",
    "remote",
}

DELETE_PROTECTED_TYPES = {
    "storage_bucket",
    "sql_database",
    "persistent_disk",
}


# ============================================================
# STRICT SCHEMA
# ============================================================

class State(BaseModel):
    model_config = ConfigDict(extra="forbid")

    backend: StrictStr
    locked: StrictBool


class Action(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: StrictStr
    args: dict[str, Any]


class Resource(BaseModel):
    model_config = ConfigDict(extra="forbid")

    address: StrictStr
    type: StrictStr
    action: Literal["create", "update", "delete"]
    labels: dict[str, StrictStr]
    secret: StrictStr | None
    forceDestroy: StrictBool


class TerraformPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    environment: StrictStr
    state: State
    providerVersion: StrictStr
    destroyApproved: StrictBool
    resource: Resource


class Decision(BaseModel):
    decision: str
    reason: str


# ============================================================
# INVALID SCHEMA HANDLER
# ============================================================

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
):
    return JSONResponse(
        status_code=200,
        content={
            "decision": "reject",
            "reason": "INVALID_PLAN",
        },
    )


# ============================================================
# RESPONSE HELPERS
# ============================================================

def reject(reason: str):
    return {
        "decision": "reject",
        "reason": reason,
    }


def approve():
    return {
        "decision": "approve",
        "reason": "APPROVE",
    }


# ============================================================
# PROVIDER CHECK
# ============================================================

def provider_is_pinned(version: str) -> bool:
    return version in {
        "6.2.1",
        "= 6.2.1",
        "~> 6.0",
    }


# ============================================================
# SECRET CHECK
# ============================================================

def valid_secret_reference(secret: str) -> bool:
    return (
        secret.startswith("secret://")
        and len(secret) > len("secret://")
    )


# ============================================================
# ENDPOINT
# ============================================================

@app.post("/terraform/plan", response_model=Decision)
async def terraform_plan(plan: TerraformPlan):

    # --------------------------------------------------------
    # 1. INVALID_PLAN
    # --------------------------------------------------------
    #
    # Pydantic has already enforced:
    #
    # - exact top-level fields
    # - exact nested fields
    # - strings are actually strings
    # - booleans are actually booleans
    # - action is create/update/delete
    # - secret is string/null
    # - labels are string -> string
    #
    # --------------------------------------------------------


    # --------------------------------------------------------
    # 2. ENVIRONMENT_MISMATCH
    # --------------------------------------------------------

    if plan.environment != WORKSPACE:
        return reject("ENVIRONMENT_MISMATCH")


    # --------------------------------------------------------
    # 3. STATE_UNSAFE
    # --------------------------------------------------------

    if plan.state.backend not in ALLOWED_BACKENDS:
        return reject("STATE_UNSAFE")

    if plan.state.locked is not True:
        return reject("STATE_UNSAFE")


    # --------------------------------------------------------
    # 4. UNPINNED_PROVIDER
    # --------------------------------------------------------

    if not provider_is_pinned(plan.providerVersion):
        return reject("UNPINNED_PROVIDER")


    # --------------------------------------------------------
    # 5. MISSING_LABELS
    # --------------------------------------------------------

    labels = plan.resource.labels

    for key, expected_value in REQUIRED_LABELS.items():
        if key not in labels:
            return reject("MISSING_LABELS")

        if labels[key] != expected_value:
            return reject("MISSING_LABELS")


    # --------------------------------------------------------
    # 6. PLAINTEXT_SECRET
    # --------------------------------------------------------

    secret = plan.resource.secret

    if secret is not None:
        if not valid_secret_reference(secret):
            return reject("PLAINTEXT_SECRET")


    # --------------------------------------------------------
    # 7. DELETE_NOT_APPROVED
    # --------------------------------------------------------

    if (
        plan.resource.action == "delete"
        and plan.resource.type in DELETE_PROTECTED_TYPES
        and plan.destroyApproved is not True
    ):
        return reject("DELETE_NOT_APPROVED")


    # --------------------------------------------------------
    # 8. FORCE_DESTROY
    # --------------------------------------------------------

    if (
        plan.environment == WORKSPACE
        and plan.resource.type == "storage_bucket"
        and plan.resource.forceDestroy is True
    ):
        return reject("FORCE_DESTROY")


    # --------------------------------------------------------
    # ALL RULES PASSED
    # --------------------------------------------------------

    return approve()