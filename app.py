from typing import Any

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


# ---------------------------------------------------------
# Strict input models
# ---------------------------------------------------------

class State(BaseModel):
    model_config = ConfigDict(extra="forbid")

    backend: StrictStr
    locked: StrictBool


class Resource(BaseModel):
    model_config = ConfigDict(extra="forbid")

    address: StrictStr
    type: StrictStr
    action: StrictStr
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


# ---------------------------------------------------------
# Invalid JSON/schema -> required response
# ---------------------------------------------------------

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


# ---------------------------------------------------------
# Helpers
# ---------------------------------------------------------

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


def valid_secret_reference(secret: str) -> bool:
    """
    Valid secret:
        secret://something

    Invalid:
        ""
        "password"
        "secret"
        "secret://"
    """

    return (
        secret.startswith("secret://")
        and len(secret) > len("secret://")
    )


def provider_is_pinned(version: str) -> bool:
    """
    Accepted:
        6.2.1
        = 6.2.1
        ~> 6.0

    Rejected:
        >= 6.0
        >
        <
        *
        latest
        other unpinned constraints
    """

    if version == "6.2.1":
        return True

    if version == "= 6.2.1":
        return True

    if version == "~> 6.0":
        return True

    return False


# ---------------------------------------------------------
# Endpoint
# ---------------------------------------------------------

@app.post("/terraform/plan", response_model=Decision)
async def terraform_plan(plan: TerraformPlan):

    # =====================================================
    # 1. REQUEST / NESTED OBJECT TYPES
    # =====================================================
    #
    # Pydantic strict models have already validated:
    #
    # environment       -> string
    # state             -> object
    # state.backend     -> string
    # state.locked      -> boolean
    # providerVersion   -> string
    # destroyApproved   -> boolean
    # resource          -> object
    # resource.address  -> string
    # resource.type     -> string
    # resource.action   -> string
    # resource.labels   -> object[str, str]
    # resource.secret   -> string or null
    # resource.forceDestroy -> boolean
    #
    # Therefore execution reaches here only when rule 1 passes.
    # =====================================================


    # =====================================================
    # 2. ENVIRONMENT
    # =====================================================

    if plan.environment != WORKSPACE:
        return reject("ENVIRONMENT_MISMATCH")


    # =====================================================
    # 3. STATE SAFETY
    # =====================================================

    if plan.state.backend not in ALLOWED_BACKENDS:
        return reject("STATE_UNSAFE")

    if plan.state.locked is not True:
        return reject("STATE_UNSAFE")


    # =====================================================
    # 4. PROVIDER PINNING
    # =====================================================

    if not provider_is_pinned(plan.providerVersion):
        return reject("UNPINNED_PROVIDER")


    # =====================================================
    # 5. REQUIRED LABELS
    # =====================================================

    for key, expected_value in REQUIRED_LABELS.items():

        if key not in plan.resource.labels:
            return reject("MISSING_LABELS")

        if plan.resource.labels[key] != expected_value:
            return reject("MISSING_LABELS")


    # =====================================================
    # 6. SECRET SAFETY
    # =====================================================

    secret = plan.resource.secret

    if secret is not None:
        if not valid_secret_reference(secret):
            return reject("PLAINTEXT_SECRET")


    # =====================================================
    # 7. DELETE APPROVAL
    # =====================================================

    if (
        plan.resource.action == "delete"
        and plan.resource.type in DELETE_PROTECTED_TYPES
    ):
        if plan.destroyApproved is not True:
            return reject("DELETE_NOT_APPROVED")


    # =====================================================
    # 8. FORCE DESTROY
    # =====================================================

    if (
        plan.resource.type == "storage_bucket"
        and plan.resource.action in {"create", "update", "delete"}
        and plan.resource.forceDestroy is True
        and plan.environment == WORKSPACE
    ):
        return reject("FORCE_DESTROY")


    # =====================================================
    # EVERYTHING PASSED
    # =====================================================

    return approve()