package models_test

import (
	"testing"

	"github.com/alwitt/haven/models"
	"github.com/apex/log"
	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"
	"github.com/oklog/ulid/v2"
	"github.com/stretchr/testify/assert"
)

func TestRecordVersionAssociatedData(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	base := models.RecordVersion{
		ID:       ulid.Make().String(),
		RecordID: uuid.NewString(),
		EncKeyID: uuid.NewString(),
	}

	// Deterministic, and independent of fields outside the binding
	assert.Equal(base.AssociatedData(), base.AssociatedData())
	{
		withPayload := base
		withPayload.EncValue = []byte(uuid.NewString())
		withPayload.EncNonce = []byte(uuid.NewString())
		assert.Equal(base.AssociatedData(), withPayload.AssociatedData())
	}

	// Any one bound field changing changes the output
	{
		other := base
		other.ID = ulid.Make().String()
		assert.NotEqual(base.AssociatedData(), other.AssociatedData())
	}
	{
		other := base
		other.RecordID = uuid.NewString()
		assert.NotEqual(base.AssociatedData(), other.AssociatedData())
	}
	{
		other := base
		other.EncKeyID = uuid.NewString()
		assert.NotEqual(base.AssociatedData(), other.AssociatedData())
	}
}

// TestRecordVersionLimitValidation verifies that a record's version limit is either unset or
// at least 1.
//
// A limit of 0 would prune the version a write has just added, so it is refused rather than
// read as "no limit".
func TestRecordVersionLimitValidation(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	v := validator.New()
	assert.Nil(models.RegisterWithValidator(v))

	withLimit := func(limit *int) *models.Record {
		return &models.Record{ID: uuid.NewString(), Name: uuid.NewString(), MaxVersions: limit}
	}

	// No limit keeps every version
	assert.Nil(v.Struct(withLimit(nil)))

	for _, limit := range []int{1, 2, 1000} {
		assert.Nil(v.Struct(withLimit(&limit)), "limit %d", limit)
	}
	for _, limit := range []int{0, -1} {
		assert.Error(v.Struct(withLimit(&limit)), "limit %d", limit)
	}
}

// TestRecordVersionLimitEventMetadata verifies the validation of the metadata carried by the
// version prune and version limit change audit events.
func TestRecordVersionLimitEventMetadata(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	v := validator.New()
	assert.Nil(models.RegisterWithValidator(v))

	recordID := uuid.NewString()
	recordName := uuid.NewString()

	// Case 0: a prune lists the versions it removed
	{
		valid := models.SystemEventRecordVersionsPruned{
			RecordID:   recordID,
			RecordName: recordName,
			VersionIDs: []string{ulid.Make().String(), ulid.Make().String()},
		}
		assert.Nil(v.Struct(&valid))

		// A prune which removed nothing is not an event
		noVersions := valid
		noVersions.VersionIDs = []string{}
		assert.Error(v.Struct(&noVersions))
		noVersions.VersionIDs = nil
		assert.Error(v.Struct(&noVersions))

		blankVersion := valid
		blankVersion.VersionIDs = []string{ulid.Make().String(), ""}
		assert.Error(v.Struct(&blankVersion))

		badRecord := valid
		badRecord.RecordID = "not-a-uuid"
		assert.Error(v.Struct(&badRecord))

		noName := valid
		noName.RecordName = ""
		assert.Error(v.Struct(&noName))
	}

	// Case 1: a limit change carries both limits, either of which may be unset
	{
		two, zero := 2, 0
		for _, entry := range []models.SystemEventRecordVersionLimitChanged{
			{RecordID: recordID, RecordName: recordName, NewMaxVersions: &two},
			{RecordID: recordID, RecordName: recordName, OldMaxVersions: &two},
			{RecordID: recordID, RecordName: recordName},
		} {
			assert.Nil(v.Struct(&entry))
		}

		assert.Error(v.Struct(&models.SystemEventRecordVersionLimitChanged{
			RecordID: recordID, RecordName: recordName, NewMaxVersions: &zero,
		}))
		assert.Error(v.Struct(&models.SystemEventRecordVersionLimitChanged{
			RecordID: recordID, RecordName: recordName, OldMaxVersions: &zero,
		}))
		assert.Error(v.Struct(&models.SystemEventRecordVersionLimitChanged{
			RecordID: "not-a-uuid", RecordName: recordName,
		}))
	}
}

// TestRecordRenamedEventMetadata verifies the validation of the metadata carried by the record
// rename audit event.
func TestRecordRenamedEventMetadata(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	v := validator.New()
	assert.Nil(models.RegisterWithValidator(v))

	valid := models.SystemEventRecordRenamed{
		RecordID:      uuid.NewString(),
		OldRecordName: uuid.NewString(),
		NewRecordName: uuid.NewString(),
	}
	assert.Nil(v.Struct(&valid))

	noOldName := valid
	noOldName.OldRecordName = ""
	assert.Error(v.Struct(&noOldName))

	noNewName := valid
	noNewName.NewRecordName = ""
	assert.Error(v.Struct(&noNewName))

	// A rename which keeps the name is not an event
	sameName := valid
	sameName.NewRecordName = valid.OldRecordName
	assert.Error(v.Struct(&sameName))

	badRecord := valid
	badRecord.RecordID = "not-a-uuid"
	assert.Error(v.Struct(&badRecord))
}

// TestSameVersionLimit verifies how a record's version limit compares with another, where nil
// means no limit.
func TestSameVersionLimit(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	two, otherTwo, three := 2, 2, 3
	unlimited := models.Record{ID: uuid.NewString(), Name: uuid.NewString()}
	limited := unlimited
	limited.MaxVersions = &two

	// No limit is the same as no limit
	assert.True(unlimited.SameVersionLimit(nil))

	// No limit is never the same as a limit, whichever side it is on
	assert.False(unlimited.SameVersionLimit(&two))
	assert.False(limited.SameVersionLimit(nil))

	// Set limits compare by value, not by pointer
	assert.True(limited.SameVersionLimit(&two))
	assert.True(limited.SameVersionLimit(&otherTwo))
	assert.False(limited.SameVersionLimit(&three))
}
