from datetime import datetime
from enum import Enum
from typing import Optional, Any, Dict
from pydantic import BaseModel, Field, IPvAnyAddress

# --- 1. Enums for Enforcing Choices ---
class SeverityEnum(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

# --- 2. Nested Child Models ---
class EntityModel(BaseModel):
    user: str
    host: str
    # IPvAnyAddress automatically validates formatting for IPv4 or IPv6 strings
    ip: IPvAnyAddress 

class EventDataModel(BaseModel):
    failed_attempts: int
    time_window_minutes: int
    target_system: str

# --- 3. Parent Model Correlating Everything ---
class SocAlertSchema(BaseModel):
    alert_id: str
    source: str
    alert_type: str
    
    # Strictly enforces the enum choices
    severity: SeverityEnum
    
    # Converts ISO 8601 strings automatically into native Python datetime objects
    timestamp: datetime 
    
    # Strongly-typed nested object (Required)
    entity: EntityModel
    
    # Strongly-typed nested object (Optional)
    # If missing, it safe-defaults to None instead of crashing your agent loop
    event_data: Optional[EventDataModel] = None
    
    # Catch-all field in case unexpected unstructured fields are passed in
    extra_context: Dict[str, Any] = Field(default_factory=dict)
    
    
class EnrichedAlertSchema(SocAlertSchema):
    is_after_hours: bool
    ip_is_private: bool
    severity_score: int