"""Pydantic schemas of the contract. Request bodies reject unknown fields (CONTRACTS-001 section 1) and are STRICTLY
typed (contract 1.2.5): a boolean is true or false, never "yes" or 1; an integer is not a string or a boolean."""
from pydantic import BaseModel, ConfigDict


class StrictModel(BaseModel):
    """Base class for REQUEST bodies: unknown fields and any type coercion -> VALIDATION_ERROR.
    Declare fields with StrictBool / StrictInt / StrictStr / Literal as well: it says so in the schema too."""
    model_config = ConfigDict(extra="forbid", strict=True)
