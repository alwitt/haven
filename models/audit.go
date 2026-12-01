package models

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/alwitt/goutils"
	"github.com/go-playground/validator/v10"
	"gorm.io/datatypes"
)

// SystemEventTypeENUMType system event type ENUM value type
type SystemEventTypeENUMType string

const (
	// SystemEventTypeInitialized system is initialized
	SystemEventTypeInitialized SystemEventTypeENUMType = "SYSTEM_INITIALIZED"

	// SystemEventTypeDEKRotationStarted encryption key rotation has begun
	SystemEventTypeDEKRotationStarted SystemEventTypeENUMType = "DEK_ROTATION_STARTED"

	// SystemEventTypeDEKRotationCompleted encryption key rotation has finished
	SystemEventTypeDEKRotationCompleted SystemEventTypeENUMType = "DEK_ROTATION_COMPLETED"

	// SystemEventTypeKEKRotationStarted primary RSA key pair rotation has begun
	SystemEventTypeKEKRotationStarted SystemEventTypeENUMType = "KEK_ROTATION_STARTED"

	// SystemEventTypeKEKRotationCompleted primary RSA key pair rotation has finished
	SystemEventTypeKEKRotationCompleted SystemEventTypeENUMType = "KEK_ROTATION_COMPLETED"

	// SystemEventTypeNewEncryptionKey new encryption key is being added
	SystemEventTypeNewEncryptionKey SystemEventTypeENUMType = "ADD_NEW_ENCRYPTION_KEY"

	// SystemEventTypeRetireEncryptionKey encryption key is being retired to decrypt-only
	SystemEventTypeRetireEncryptionKey SystemEventTypeENUMType = "RETIRE_ENCRYPTION_KEY"

	// SystemEventTypeDeleteEncryptionKey encryption key is deleted
	SystemEventTypeDeleteEncryptionKey SystemEventTypeENUMType = "DELETE_ENCRYPTION_KEY"

	// SystemEventTypeAddNewRecord new data record is being added
	SystemEventTypeAddNewRecord SystemEventTypeENUMType = "ADD_NEW_RECORD"

	// SystemEventTypeDeleteRecord data record is deleted
	SystemEventTypeDeleteRecord SystemEventTypeENUMType = "DELETE_RECORD"

	// SystemEventTypePurgeRecordVersion a record version which could not be decrypted is
	// destroyed
	SystemEventTypePurgeRecordVersion SystemEventTypeENUMType = "PURGE_UNDECRYPTABLE_VERSION"

	// SystemEventTypePruneRecordVersions the oldest versions of a data record are pruned to
	// keep it within its version limit
	SystemEventTypePruneRecordVersions SystemEventTypeENUMType = "PRUNE_RECORD_VERSIONS"

	// SystemEventTypeUpdateRecordVersionLimit the version limit of a data record is changed
	SystemEventTypeUpdateRecordVersionLimit SystemEventTypeENUMType = "UPDATE_RECORD_VERSION_LIMIT"

	// SystemEventTypeRenameRecord a data record is given a new name
	SystemEventTypeRenameRecord SystemEventTypeENUMType = "RENAME_RECORD"
)

// Values all valid SystemEventTypeENUMType values
func (SystemEventTypeENUMType) Values() []SystemEventTypeENUMType {
	return []SystemEventTypeENUMType{
		SystemEventTypeInitialized,
		SystemEventTypeDEKRotationStarted,
		SystemEventTypeDEKRotationCompleted,
		SystemEventTypeKEKRotationStarted,
		SystemEventTypeKEKRotationCompleted,
		SystemEventTypeNewEncryptionKey,
		SystemEventTypeRetireEncryptionKey,
		SystemEventTypeDeleteEncryptionKey,
		SystemEventTypeAddNewRecord,
		SystemEventTypeDeleteRecord,
		SystemEventTypePurgeRecordVersion,
		SystemEventTypePruneRecordVersions,
		SystemEventTypeUpdateRecordVersionLimit,
		SystemEventTypeRenameRecord,
	}
}

// SystemEventAudit recording of events occurring at the system level
type SystemEventAudit struct {
	// ID audit entry ID
	ID string `json:"id" gorm:"column:id;primaryKey;unique" validate:"required"`
	// EventType system event type
	EventType SystemEventTypeENUMType `json:"type" gorm:"column:type;not null" validate:"required,system_event_type"`
	// Metadata a metadata relating to the event
	Metadata datatypes.JSON `json:"metadata,omitempty" gorm:"column:metadata;default:null"`
	// CreatedAt entry creation timestamp
	CreatedAt time.Time `json:"created_at"`
	// UpdatedAt entry update timestamp
	UpdatedAt time.Time `json:"updated_at"`
}

// ParseMetadata parse the metadata based on the event type
func (a SystemEventAudit) ParseMetadata(validator *validator.Validate) (interface{}, error) {
	switch a.EventType {
	// Encryption key related system audit events
	case SystemEventTypeNewEncryptionKey:
		fallthrough
	case SystemEventTypeRetireEncryptionKey:
		fallthrough
	case SystemEventTypeDeleteEncryptionKey:
		var parsed SystemEventEncKeyRelated
		if err := json.Unmarshal(a.Metadata, &parsed); err != nil {
			return nil, goutils.NewConsistencyError(
				fmt.Sprintf("system event '%s' metadata parse failed", a.EventType), err, true,
			)
		}
		if err := validator.Struct(&parsed); err != nil {
			return nil, goutils.NewValidationError(
				fmt.Sprintf("system event '%s' metadata validation failed", a.EventType), err, true,
			)
		}
		return parsed, nil

	// Data record related system audit events
	case SystemEventTypeAddNewRecord:
		fallthrough
	case SystemEventTypeDeleteRecord:
		var parsed SystemEventDataRecordRelated
		if err := json.Unmarshal(a.Metadata, &parsed); err != nil {
			return nil, goutils.NewConsistencyError(
				fmt.Sprintf("system event '%s' metadata parse failed", a.EventType), err, true,
			)
		}
		if err := validator.Struct(&parsed); err != nil {
			return nil, goutils.NewValidationError(
				fmt.Sprintf("system event '%s' metadata validation failed", a.EventType), err, true,
			)
		}
		return parsed, nil

	// Data record version related system audit events
	case SystemEventTypePurgeRecordVersion:
		var parsed SystemEventRecordVersionRelated
		if err := json.Unmarshal(a.Metadata, &parsed); err != nil {
			return nil, goutils.NewConsistencyError(
				fmt.Sprintf("system event '%s' metadata parse failed", a.EventType), err, true,
			)
		}
		if err := validator.Struct(&parsed); err != nil {
			return nil, goutils.NewValidationError(
				fmt.Sprintf("system event '%s' metadata validation failed", a.EventType), err, true,
			)
		}
		return parsed, nil

	// Data record version limit related system audit events
	case SystemEventTypePruneRecordVersions:
		var parsed SystemEventRecordVersionsPruned
		if err := json.Unmarshal(a.Metadata, &parsed); err != nil {
			return nil, goutils.NewConsistencyError(
				fmt.Sprintf("system event '%s' metadata parse failed", a.EventType), err, true,
			)
		}
		if err := validator.Struct(&parsed); err != nil {
			return nil, goutils.NewValidationError(
				fmt.Sprintf("system event '%s' metadata validation failed", a.EventType), err, true,
			)
		}
		return parsed, nil

	case SystemEventTypeUpdateRecordVersionLimit:
		var parsed SystemEventRecordVersionLimitChanged
		if err := json.Unmarshal(a.Metadata, &parsed); err != nil {
			return nil, goutils.NewConsistencyError(
				fmt.Sprintf("system event '%s' metadata parse failed", a.EventType), err, true,
			)
		}
		if err := validator.Struct(&parsed); err != nil {
			return nil, goutils.NewValidationError(
				fmt.Sprintf("system event '%s' metadata validation failed", a.EventType), err, true,
			)
		}
		return parsed, nil

	// Data record rename system audit events
	case SystemEventTypeRenameRecord:
		var parsed SystemEventRecordRenamed
		if err := json.Unmarshal(a.Metadata, &parsed); err != nil {
			return nil, goutils.NewConsistencyError(
				fmt.Sprintf("system event '%s' metadata parse failed", a.EventType), err, true,
			)
		}
		if err := validator.Struct(&parsed); err != nil {
			return nil, goutils.NewValidationError(
				fmt.Sprintf("system event '%s' metadata validation failed", a.EventType), err, true,
			)
		}
		return parsed, nil
	}
	return nil, nil
}

// SystemEventEncKeyRelated system event metadata related to encryption key
type SystemEventEncKeyRelated struct {
	// KeyID the encryption key added
	KeyID string `json:"key_id" validate:"required,uuid_rfc4122"`
}

// SystemEventDataRecordRelated system event metadata related to data record
type SystemEventDataRecordRelated struct {
	// RecordID the data record ID
	RecordID string `json:"record_id" validate:"required,uuid_rfc4122"`
	// RecordName the data record name
	RecordName string `json:"record_name" validate:"required"`
}

// SystemEventRecordVersionRelated system event metadata related to one data record version
type SystemEventRecordVersionRelated struct {
	// VersionID the data record version ID
	VersionID string `json:"version_id" validate:"required"`
	// RecordID the parent data record ID
	RecordID string `json:"record_id" validate:"required,uuid_rfc4122"`
	// RecordName the parent data record name
	RecordName string `json:"record_name" validate:"required"`
}

// SystemEventRecordVersionsPruned system event metadata listing the versions pruned from one
// data record to keep it within its version limit
type SystemEventRecordVersionsPruned struct {
	// RecordID the data record ID
	RecordID string `json:"record_id" validate:"required,uuid_rfc4122"`
	// RecordName the data record name
	RecordName string `json:"record_name" validate:"required"`
	// VersionIDs the IDs of the pruned versions, oldest first
	VersionIDs []string `json:"version_ids" validate:"required,min=1,dive,required"`
}

// SystemEventRecordVersionLimitChanged system event metadata for a change to a data record's
// version limit
type SystemEventRecordVersionLimitChanged struct {
	// RecordID the data record ID
	RecordID string `json:"record_id" validate:"required,uuid_rfc4122"`
	// RecordName the data record name
	RecordName string `json:"record_name" validate:"required"`
	// OldMaxVersions the version limit before the change; nil means no limit
	OldMaxVersions *int `json:"old_max_versions,omitempty" validate:"omitempty,min=1"`
	// NewMaxVersions the version limit after the change; nil means no limit
	NewMaxVersions *int `json:"new_max_versions,omitempty" validate:"omitempty,min=1"`
}

// SystemEventRecordRenamed system event metadata for a data record given a new name
type SystemEventRecordRenamed struct {
	// RecordID the data record ID
	RecordID string `json:"record_id" validate:"required,uuid_rfc4122"`
	// OldRecordName the data record name before the rename
	OldRecordName string `json:"old_record_name" validate:"required"`
	// NewRecordName the data record name after the rename; a rename which keeps the name is
	// not an event
	NewRecordName string `json:"new_record_name" validate:"required,nefield=OldRecordName"`
}
