package db_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/alwitt/goutils"
	"github.com/alwitt/haven/db"
	"github.com/alwitt/haven/models"
	"github.com/apex/log"
	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"
	"github.com/oklog/ulid/v2"
	"github.com/stretchr/testify/assert"
	"gorm.io/gorm/logger"
)

// TestDBCreateDataRecord verifies the behavior of `Database.DefineNewRecord`,
// `Database.GetRecord`, and `Database.DeleteRecord`.
func TestDBCreateDataRecord(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	utCtx := context.Background()

	// Create a unique temporary DB file for this test
	testDB := fmt.Sprintf("/tmp/haven_ut_%s.db", ulid.Make().String())
	log.WithField("db", testDB).Debug("Test database")

	// Create a new DB connection
	uut, err := db.NewConnection(db.GetSqliteDialector(testDB), logger.Error)
	assert.Nil(err)

	// Create database tables
	assert.Nil(uut.RunSQLInTransaction(utCtx, db.DefineTables))

	// The record data API is closed outside the READY state
	markSystemReady(utCtx, t, uut)

	// -------------------------------------------------------------------------
	// 1 – Define a new data record (test record 1)
	var rec1 models.Record
	rec1Name := uuid.NewString()
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.DefineNewRecord(ctx, rec1Name, nil)
		if err != nil {
			return err
		}
		rec1 = r
		return nil
	})
	assert.Nil(err)

	// 2 – Get back test record 1 and verify its content
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.GetRecord(ctx, rec1.ID)
		if err != nil {
			return err
		}
		assert.Equal(rec1Name, r.Name)
		return nil
	})
	assert.Nil(err)

	// -------------------------------------------------------------------------
	// 3 – Define a new data record (test record 2)
	var rec2 models.Record
	rec2Name := uuid.NewString()
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.DefineNewRecord(ctx, rec2Name, nil)
		if err != nil {
			return err
		}
		rec2 = r
		return nil
	})
	assert.Nil(err)

	// 4 – Get back test record 2 and verify its content
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.GetRecord(ctx, rec2.ID)
		if err != nil {
			return err
		}
		assert.Equal(rec2Name, r.Name)
		return nil
	})
	assert.Nil(err)

	// -------------------------------------------------------------------------
	// 5 – Define a new data record using the same name as test record 1 (should fail)
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		_, err := dbClient.DefineNewRecord(ctx, rec1Name, nil)
		return err
	})
	assert.Error(err) // duplicate name should trigger an error

	// -------------------------------------------------------------------------
	// 6 – Delete test record 1
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		return dbClient.DeleteRecord(ctx, rec1.ID)
	})
	assert.Nil(err)

	// 7 – Get back test record 1 (should fail as not found)
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		_, err := dbClient.GetRecord(ctx, rec1.ID)
		return err
	})
	var notFound goutils.NotFoundError
	assert.ErrorAs(err, &notFound)

	// -------------------------------------------------------------------------
	// 8 – Define a new data record using the same name as test record 1 (test record 3)
	var rec3 models.Record
	rec3Name := rec1Name
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.DefineNewRecord(ctx, rec3Name, nil)
		if err != nil {
			return err
		}
		rec3 = r
		return nil
	})
	assert.Nil(err)

	// 9 – Get back test record 3 and verify its content
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.GetRecord(ctx, rec3.ID)
		if err != nil {
			return err
		}
		assert.Equal(rec3Name, r.Name)
		return nil
	})
	assert.Nil(err)

	// -------------------------------------------------------------------------
	// 10 – List system audit events
	var events []models.SystemEventAudit
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		events, err = dbClient.ListSystemEvents(ctx, db.SystemEventQueryFilter{
			EventTypes: []models.SystemEventTypeENUMType{
				models.SystemEventTypeAddNewRecord, models.SystemEventTypeDeleteRecord,
			},
		})
		return err
	})
	assert.Nil(err)

	// There should be 4 record events, alongside the system lifecycle events
	assert.Len(events, 4)

	// Register validator for metadata parsing
	validate := validator.New()
	assert.Nil(models.RegisterWithValidator(validate))

	// Count event types and verify metadata
	createEvents := map[string]string{}
	deleteEvents := 0
	for _, e := range events {
		meta, err := e.ParseMetadata(validate)
		assert.Nil(err)
		encMeta, ok := meta.(models.SystemEventDataRecordRelated)
		assert.True(ok)

		switch e.EventType {
		case models.SystemEventTypeAddNewRecord:
			assert.Contains([]string{rec1.ID, rec2.ID, rec3.ID}, encMeta.RecordID)
			if encMeta.RecordID == rec1.ID {
				assert.Equal(rec1Name, encMeta.RecordName)
				createEvents[rec1.ID] = rec1Name
			}
			if encMeta.RecordID == rec2.ID {
				assert.Equal(rec2Name, encMeta.RecordName)
				createEvents[rec2.ID] = rec2Name
			}
			if encMeta.RecordID == rec3.ID {
				assert.Equal(rec3Name, encMeta.RecordName)
				createEvents[rec3.ID] = rec3Name
			}
		case models.SystemEventTypeDeleteRecord:
			deleteEvents++
			assert.Equal(rec1.ID, encMeta.RecordID)
			assert.Equal(rec1Name, encMeta.RecordName)
		}
	}

	assert.Equal(3, len(createEvents))
	assert.Equal(1, deleteEvents)
}

// TestDBFindRecordByName verifies the behavior of Database.GetRecordByName.
func TestDBFindRecordByName(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	utCtx := context.Background()

	// Create a unique temporary DB file for this test
	testDB := fmt.Sprintf("/tmp/haven_ut_%s.db", ulid.Make().String())
	log.WithField("db", testDB).Debug("Test database")

	// Create a new DB connection
	uut, err := db.NewConnection(db.GetSqliteDialector(testDB), logger.Error)
	assert.Nil(err)

	// Create database tables
	assert.Nil(uut.RunSQLInTransaction(utCtx, db.DefineTables))

	// The record data API is closed outside the READY state
	markSystemReady(utCtx, t, uut)

	// ---------- Create test record 1 ----------
	var rec1 models.Record
	rec1Name := uuid.NewString()
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.DefineNewRecord(ctx, rec1Name, nil)
		if err != nil {
			return err
		}
		rec1 = r
		return nil
	})
	assert.Nil(err)

	// Verify GetRecord by ID for record 1
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.GetRecord(ctx, rec1.ID)
		if err != nil {
			return err
		}
		assert.Equal(rec1Name, r.Name)
		return nil
	})
	assert.Nil(err)

	// ---------- Create test record 2 ----------
	var rec2 models.Record
	rec2Name := uuid.NewString()
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.DefineNewRecord(ctx, rec2Name, nil)
		if err != nil {
			return err
		}
		rec2 = r
		return nil
	})
	assert.Nil(err)

	// Verify GetRecord by ID for record 2
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.GetRecord(ctx, rec2.ID)
		if err != nil {
			return err
		}
		assert.Equal(rec2Name, r.Name)
		return nil
	})
	assert.Nil(err)

	// ---------- Fetch record 1 by name ----------
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.GetRecordByName(ctx, rec1Name)
		if err != nil {
			return err
		}
		assert.Equal(rec1.ID, r.ID)
		assert.Equal(rec1Name, r.Name)
		return nil
	})
	assert.Nil(err)

	// ---------- Fetch record 2 by name ----------
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.GetRecordByName(ctx, rec2Name)
		if err != nil {
			return err
		}
		assert.Equal(rec2.ID, r.ID)
		assert.Equal(rec2Name, r.Name)
		return nil
	})
	assert.Nil(err)

	// ---------- Fetch an unknown name (should fail as not found) ----------
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		_, err := dbClient.GetRecordByName(ctx, uuid.NewString())
		return err
	})
	var notFound goutils.NotFoundError
	assert.ErrorAs(err, &notFound)
}

// TestDBListRecords – verifies that Database.ListRecords correctly returns
// all records that have been created.
func TestDBListRecords(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	utCtx := context.Background()

	// Create a unique temporary DB file for this test
	testDB := fmt.Sprintf("/tmp/haven_ut_%s.db", ulid.Make().String())
	log.WithField("db", testDB).Debug("Test database")

	// Create a new DB connection
	uut, err := db.NewConnection(db.GetSqliteDialector(testDB), logger.Error)
	assert.Nil(err)

	// Create database tables
	assert.Nil(uut.RunSQLInTransaction(utCtx, db.DefineTables))

	// The record data API is closed outside the READY state
	markSystemReady(utCtx, t, uut)

	// -------------------------------------------------------------------------
	// 1 – Define three new data records
	// -------------------------------------------------------------------------
	var (
		rec1, rec2, rec3 models.Record
	)
	rec1Name := uuid.NewString()
	rec2Name := uuid.NewString()
	rec3Name := uuid.NewString()

	// Record 1
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.DefineNewRecord(ctx, rec1Name, nil)
		if err != nil {
			return err
		}
		rec1 = r
		return nil
	})
	assert.Nil(err)

	// Record 2
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.DefineNewRecord(ctx, rec2Name, nil)
		if err != nil {
			return err
		}
		rec2 = r
		return nil
	})
	assert.Nil(err)

	// Record 3
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		r, err := dbClient.DefineNewRecord(ctx, rec3Name, nil)
		if err != nil {
			return err
		}
		rec3 = r
		return nil
	})
	assert.Nil(err)

	// -------------------------------------------------------------------------
	// 2 – List all data records
	// -------------------------------------------------------------------------
	var records []models.Record
	err = uut.UseDatabaseInTransaction(utCtx, func(ctx context.Context, dbClient db.Database) error {
		records, err = dbClient.ListRecords(ctx, db.RecordQueryFilter{})
		return err
	})
	assert.Nil(err)

	// There should be exactly three records
	assert.Len(records, 3)

	// Build a map of ID -> Name for easier verification
	nameMap := map[string]string{}
	for _, r := range records {
		nameMap[r.ID] = r.Name
	}

	// Verify that each expected record is present with the correct name
	assert.Equal(rec1Name, nameMap[rec1.ID])
	assert.Equal(rec2Name, nameMap[rec2.ID])
	assert.Equal(rec3Name, nameMap[rec3.ID])
}

// TestDBDefineRecordWithVersionLimit verifies that a record can be defined with a version
// limit, and that a limit below 1 is refused.
func TestDBDefineRecordWithVersionLimit(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	utCtx := context.Background()
	uut := newTestDBClient(utCtx, t)
	markSystemReady(utCtx, t, uut)

	define := func(name string, maxVersions *int) (models.Record, error) {
		var record models.Record
		err := uut.UseDatabaseInTransaction(
			utCtx, func(ctx context.Context, dbClient db.Database) error {
				var err error
				record, err = dbClient.DefineNewRecord(ctx, name, maxVersions)
				return err
			},
		)
		return record, err
	}

	readBack := func(name string) (models.Record, error) {
		var record models.Record
		err := uut.UseDatabaseInTransaction(
			utCtx, func(ctx context.Context, dbClient db.Database) error {
				var err error
				record, err = dbClient.GetRecordByName(ctx, name)
				return err
			},
		)
		return record, err
	}

	// Case 0: a limit is stored with the record
	{
		name := uuid.NewString()
		limit := 3
		created, err := define(name, &limit)
		assert.Nil(err)
		if assert.NotNil(created.MaxVersions) {
			assert.Equal(3, *created.MaxVersions)
		}

		stored, err := readBack(name)
		assert.Nil(err)
		if assert.NotNil(stored.MaxVersions) {
			assert.Equal(3, *stored.MaxVersions)
		}
	}

	// Case 1: no limit keeps every version
	{
		name := uuid.NewString()
		created, err := define(name, nil)
		assert.Nil(err)
		assert.Nil(created.MaxVersions)

		stored, err := readBack(name)
		assert.Nil(err)
		assert.Nil(stored.MaxVersions)
	}

	// Case 2: a limit below 1 is refused, and leaves no record behind
	for _, limit := range []int{0, -1} {
		name := uuid.NewString()
		_, err := define(name, &limit)
		assert.ErrorAs(err, &goutils.ValidationError{}, "limit %d", limit)

		_, err = readBack(name)
		assert.ErrorAs(err, &goutils.NotFoundError{}, "limit %d", limit)
	}

	// Only the two records which were created are audited
	var events []models.SystemEventAudit
	assert.Nil(uut.UseDatabaseInTransaction(
		utCtx, func(ctx context.Context, dbClient db.Database) error {
			var err error
			events, err = dbClient.ListSystemEvents(ctx, db.SystemEventQueryFilter{
				EventTypes: []models.SystemEventTypeENUMType{models.SystemEventTypeAddNewRecord},
			})
			return err
		},
	))
	assert.Len(events, 2)
}

// TestDBUpdateRecordName verifies that renaming a record keeps its ID, version limit and
// versions, refuses a name already in use, and audits each rename.
func TestDBUpdateRecordName(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	utCtx := context.Background()
	fixture := newRecordFixture(utCtx, t)

	limit := 2
	oldName := uuid.NewString()
	renamed := fixture.defineRecord(oldName, &limit)
	written := []string{fixture.writeVersion(renamed), fixture.writeVersion(renamed)}

	otherName := uuid.NewString()
	other := fixture.defineRecord(otherName, nil)

	newName := uuid.NewString()

	// Case 0: a rename keeps the record's ID, version limit and versions
	{
		updated, err := fixture.renameRecord(renamed.ID, newName)
		assert.Nil(err)
		assert.Equal(renamed.ID, updated.ID)
		assert.Equal(newName, updated.Name)
		if assert.NotNil(updated.MaxVersions) {
			assert.Equal(limit, *updated.MaxVersions)
		}

		found, err := fixture.recordByName(newName)
		assert.Nil(err)
		assert.Equal(renamed.ID, found.ID)
		if assert.NotNil(found.MaxVersions) {
			assert.Equal(limit, *found.MaxVersions)
		}

		_, err = fixture.recordByName(oldName)
		assert.ErrorAs(err, &goutils.NotFoundError{})

		assert.Equal(written, fixture.survivingVersionIDs(renamed))

		renames := fixture.renameEvents()
		if assert.Len(renames, 1) {
			assert.Equal(renamed.ID, renames[0].RecordID)
			assert.Equal(oldName, renames[0].OldRecordName)
			assert.Equal(newName, renames[0].NewRecordName)
		}
	}

	// Case 1: renaming a record to the name it already has changes nothing, so audits nothing
	{
		updated, err := fixture.renameRecord(renamed.ID, newName)
		assert.Nil(err)
		assert.Equal(newName, updated.Name)
		assert.Len(fixture.renameEvents(), 1)
	}

	// Case 2: a name held by another record is refused, and both records keep their names
	{
		_, err := fixture.renameRecord(renamed.ID, otherName)
		assert.ErrorAs(err, &goutils.ConsistencyError{})
		assert.Equal(newName, fixture.storedRecord(renamed.ID).Name)
		assert.Equal(otherName, fixture.storedRecord(other.ID).Name)
		assert.Len(fixture.renameEvents(), 1)
	}

	// Case 3: an empty name is refused, and leaves the record as it was
	{
		_, err := fixture.renameRecord(renamed.ID, "")
		assert.ErrorAs(err, &goutils.ValidationError{})
		assert.Equal(newName, fixture.storedRecord(renamed.ID).Name)
		assert.Len(fixture.renameEvents(), 1)
	}

	// Case 4: an unknown record is reported as not found
	{
		_, err := fixture.renameRecord(uuid.NewString(), uuid.NewString())
		assert.ErrorAs(err, &goutils.NotFoundError{})
	}

	// Case 5: the old name is free for a new record
	{
		reused := fixture.defineRecord(oldName, nil)
		assert.NotEqual(renamed.ID, reused.ID)
	}

	// Case 6: the version limit still applies, and later events carry the new name
	{
		written = append(written, fixture.writeVersion(renamed))
		assert.Equal(written[1:], fixture.survivingVersionIDs(renamed))

		prunes := fixture.pruneEvents()
		if assert.Len(prunes, 1) {
			assert.Equal(renamed.ID, prunes[0].RecordID)
			assert.Equal(newName, prunes[0].RecordName)
			assert.Equal(written[:1], prunes[0].VersionIDs)
		}
	}
}
