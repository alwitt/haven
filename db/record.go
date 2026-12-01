package db

import (
	"context"
	"fmt"
	"time"

	"github.com/alwitt/goutils"
	"github.com/alwitt/haven/models"
	"github.com/google/uuid"
	"github.com/oklog/ulid/v2"
	"gorm.io/gorm"
)

// ======================================================================================
// Data records

// requireSystemReady refuse a record data change unless the system is ready for normal
// operation
//
// A maintenance action owns the cryptographic material in every other state, and a record
// written underneath one would be missed by a key rotation. The check runs inside the
// caller's transaction, so it sees the state that transaction will write against.
func (d *databaseImpl) requireSystemReady() error {
	entry, err := d.getSystemParamEntry()
	if err != nil {
		return goutils.NewRuntimeError("unable to fetch system parameter entry", err, true)
	}
	if entry.State != models.SystemStateReady {
		return goutils.NewRuntimeError(
			fmt.Sprintf(
				"system is in state '%s'; complete the outstanding maintenance action before "+
					"changing records", entry.State,
			),
			nil, true,
		)
	}
	return nil
}

/*
DefineNewRecord define new data record

	@param ctx context.Context - execution context
	@param name string - record name
	@param maxVersions *int - the most versions the record keeps; nil keeps every version.
	    When set, it must be at least 1.
	@returns record entry
*/
func (d *databaseImpl) DefineNewRecord(
	_ context.Context, name string, maxVersions *int,
) (models.Record, error) {
	if err := d.requireSystemReady(); err != nil {
		return models.Record{}, err
	}

	newEntry := RecordDBEntry{
		Record: models.Record{
			ID:          uuid.NewString(),
			Name:        name,
			MaxVersions: maxVersions,
		},
	}

	if err := d.validator.Struct(&newEntry); err != nil {
		return models.Record{}, goutils.NewValidationError(
			fmt.Sprintf("new record '%s' is not valid", name), err, true,
		)
	}

	if tmp := d.db.Create(&newEntry); tmp.Error != nil {
		return models.Record{}, goutils.NewSQLError(
			fmt.Sprintf("new record '%s' failed insert", name), tmp.Error, true,
		)
	}

	// Record this event
	if _, err := d.defineNewSystemEvent(
		models.SystemEventTypeAddNewRecord,
		models.SystemEventDataRecordRelated{RecordID: newEntry.ID, RecordName: name},
	); err != nil {
		return models.Record{}, goutils.NewRuntimeError(
			fmt.Sprintf("failed to log add new record '%s' audit event", name), err, true,
		)
	}

	return newEntry.Record, nil
}

// getRecordEntry find a data record by ID
func (d *databaseImpl) getRecordEntry(recordID string) (RecordDBEntry, error) {
	var entry RecordDBEntry
	tmp := d.db.Where("id = ?", recordID).First(&entry)
	return entry, notFoundOrError(tmp.Error, "record", recordID)
}

/*
GetRecord fetch a data record by ID

	@param ctx context.Context - execution context
	@param recordID string - data record ID
	@returns record entry
*/
func (d *databaseImpl) GetRecord(
	_ context.Context, recordID string,
) (models.Record, error) {
	entry, err := d.getRecordEntry(recordID)
	if err != nil {
		return models.Record{}, goutils.NewRuntimeError(
			fmt.Sprintf("failed to fetch record %s", recordID), err, true,
		)
	}

	return entry.Record, nil
}

/*
GetRecordByName fetch a data record by name

	@param ctx context.Context - execution context
	@param recordName string - data record name
	@returns record entry
*/
func (d *databaseImpl) GetRecordByName(
	_ context.Context, recordName string,
) (models.Record, error) {
	var entry RecordDBEntry
	tmp := d.db.Where("name = ?", recordName).First(&entry)
	return entry.Record, notFoundOrError(tmp.Error, "record", recordName)
}

/*
ListRecords list data records

	@param ctx context.Context - execution context
	@param filters RecordQueryFilter - entry listing filter
	@return list of records
*/
func (d *databaseImpl) ListRecords(
	_ context.Context, filters RecordQueryFilter,
) ([]models.Record, error) {
	query := d.db.Model(&RecordDBEntry{})

	if filters.Limit != nil {
		query = query.Limit(*filters.Limit)
	}
	if filters.Offset != nil {
		query = query.Offset(*filters.Offset)
	}

	query = query.Order("created_at desc")

	var entries []RecordDBEntry
	if tmp := query.Find(&entries); tmp.Error != nil {
		return nil, goutils.NewSQLError("failed to list data records", tmp.Error, true)
	}

	result := []models.Record{}
	for _, entry := range entries {
		result = append(result, entry.Record)
	}

	return result, nil
}

/*
DeleteRecord delete a data record

	@param ctx context.Context - execution context
	@param recordID string - data record ID
*/
func (d *databaseImpl) DeleteRecord(_ context.Context, recordID string) error {
	if err := d.requireSystemReady(); err != nil {
		return err
	}

	entry, err := d.getRecordEntry(recordID)
	if err != nil {
		return goutils.NewRuntimeError(
			fmt.Sprintf("failed to fetch record %s", recordID), err, true,
		)
	}

	if tmp := d.db.Delete(&entry); tmp.Error != nil {
		return goutils.NewSQLError(
			fmt.Sprintf("failed to delete record %s", recordID), tmp.Error, true,
		)
	}

	// Record this event
	if _, err := d.defineNewSystemEvent(
		models.SystemEventTypeDeleteRecord,
		models.SystemEventDataRecordRelated{RecordID: entry.ID, RecordName: entry.Name},
	); err != nil {
		return goutils.NewRuntimeError(
			fmt.Sprintf("failed to log delete record '%s' audit event", entry.Name), err, true,
		)
	}

	return nil
}

/*
UpdateRecordVersionLimits change the most versions a data record keeps

The new limit is enforced at once: if the record holds more versions than it allows, the
oldest are pruned in the same transaction.

	@param ctx context.Context - execution context
	@param recordID string - data record ID
	@param maxVersions *int - the most versions the record keeps; nil keeps every version.
	    When set, it must be at least 1.
	@returns the updated record entry
*/
func (d *databaseImpl) UpdateRecordVersionLimits(
	_ context.Context, recordID string, maxVersions *int,
) (models.Record, error) {
	if err := d.requireSystemReady(); err != nil {
		return models.Record{}, err
	}

	entry, err := d.getRecordEntry(recordID)
	if err != nil {
		return models.Record{}, goutils.NewRuntimeError(
			fmt.Sprintf("failed to fetch record %s", recordID), err, true,
		)
	}

	oldMaxVersions := entry.MaxVersions
	limitChanged := !entry.SameVersionLimit(maxVersions)
	entry.MaxVersions = maxVersions

	if err := d.validator.Struct(&entry); err != nil {
		return models.Record{}, goutils.NewValidationError(
			fmt.Sprintf("new version limit for record %s is invalid", recordID), err, true,
		)
	}

	if limitChanged {
		entry.UpdatedAt = time.Now().UTC()
		if tmp := d.db.Model(&RecordDBEntry{}).
			Where("id = ?", recordID).
			Updates(map[string]interface{}{
				"max_versions": maxVersions, "updated_at": entry.UpdatedAt,
			}); tmp.Error != nil {
			return models.Record{}, goutils.NewSQLError(
				fmt.Sprintf("record %s version limit update failed", recordID), tmp.Error, true,
			)
		}

		// Record this event
		if _, err := d.defineNewSystemEvent(
			models.SystemEventTypeUpdateRecordVersionLimit,
			models.SystemEventRecordVersionLimitChanged{
				RecordID:       entry.ID,
				RecordName:     entry.Name,
				OldMaxVersions: oldMaxVersions,
				NewMaxVersions: maxVersions,
			},
		); err != nil {
			return models.Record{}, goutils.NewRuntimeError(
				fmt.Sprintf("failed to log record '%s' version limit audit event", entry.Name),
				err, true,
			)
		}
	}

	if _, err := d.enforceRecordVersionLimit(recordID); err != nil {
		return models.Record{}, err
	}

	return entry.Record, nil
}

/*
UpdateRecordName give a data record a new name

The record keeps its ID, its version limit and every version. A version's associated data
does not include the record name, so every version stays decryptable.

Renaming a record to the name it already has changes nothing and writes no audit event.

The name is checked before the update, so a name already in use is reported as a
goutils.ConsistencyError. Two transactions racing for the same free name can both pass that
check; the unique index on the name still stops the second, which then fails with a
goutils.SQLError.

	@param ctx context.Context - execution context
	@param recordID string - data record ID
	@param newName string - the new record name
	@returns the updated record entry
*/
func (d *databaseImpl) UpdateRecordName(
	_ context.Context, recordID string, newName string,
) (models.Record, error) {
	if err := d.requireSystemReady(); err != nil {
		return models.Record{}, err
	}

	entry, err := d.getRecordEntry(recordID)
	if err != nil {
		return models.Record{}, goutils.NewRuntimeError(
			fmt.Sprintf("failed to fetch record %s", recordID), err, true,
		)
	}

	if entry.Name == newName {
		return entry.Record, nil
	}

	oldName := entry.Name
	entry.Name = newName

	if err := d.validator.Struct(&entry); err != nil {
		return models.Record{}, goutils.NewValidationError(
			fmt.Sprintf("new name for record %s is invalid", recordID), err, true,
		)
	}

	// The new name must not belong to another record
	var holders int64
	if tmp := d.db.Model(&RecordDBEntry{}).
		Where("name = ?", newName).
		Count(&holders); tmp.Error != nil {
		return models.Record{}, goutils.NewSQLError(
			fmt.Sprintf("failed to check whether record name '%s' is in use", newName),
			tmp.Error, true,
		)
	}
	if holders > 0 {
		return models.Record{}, goutils.NewConsistencyError(
			fmt.Sprintf("record name '%s' is already in use", newName), nil, true,
		)
	}

	entry.UpdatedAt = time.Now().UTC()
	if tmp := d.db.Model(&RecordDBEntry{}).
		Where("id = ?", recordID).
		Updates(map[string]interface{}{
			"name": newName, "updated_at": entry.UpdatedAt,
		}); tmp.Error != nil {
		return models.Record{}, goutils.NewSQLError(
			fmt.Sprintf("record %s rename failed", recordID), tmp.Error, true,
		)
	}

	// Record this event
	if _, err := d.defineNewSystemEvent(
		models.SystemEventTypeRenameRecord,
		models.SystemEventRecordRenamed{
			RecordID: entry.ID, OldRecordName: oldName, NewRecordName: newName,
		},
	); err != nil {
		return models.Record{}, goutils.NewRuntimeError(
			fmt.Sprintf("failed to log rename record '%s' audit event", oldName), err, true,
		)
	}

	return entry.Record, nil
}

// pruneVersionBatchSize the most record versions one prune statement deletes
//
// A record that gains a limit after a long unbounded history can have far more versions to
// prune than a single statement can bind as parameters.
const pruneVersionBatchSize = 500

// enforceRecordVersionLimit prune the oldest versions of a record past its version limit
//
// The limit is read from the stored record, not from a copy the caller holds, because the
// stored row is the policy. Versions are aged out by ID: version IDs are ULIDs, which sort
// by creation time, while created_at is caller-supplied and need not be monotonic. A
// version just written therefore holds the newest ID, and is never pruned by its own write.
//
// Every prune writes one audit event listing each version it removed.
//
// Returns the IDs of the pruned versions, oldest first.
func (d *databaseImpl) enforceRecordVersionLimit(recordID string) ([]string, error) {
	entry, err := d.getRecordEntry(recordID)
	if err != nil {
		return nil, goutils.NewRuntimeError(
			fmt.Sprintf("failed to fetch record %s", recordID), err, true,
		)
	}

	if entry.MaxVersions == nil {
		return nil, nil
	}
	maxVersions := *entry.MaxVersions

	var versionIDs []string
	if tmp := d.db.Model(&RecordVersionDBEntry{}).
		Where("record_id = ?", recordID).
		Order("id asc").
		Pluck("id", &versionIDs); tmp.Error != nil {
		return nil, goutils.NewSQLError(
			fmt.Sprintf("failed to list versions of record %s", recordID), tmp.Error, true,
		)
	}

	if len(versionIDs) <= maxVersions {
		return nil, nil
	}
	pruned := versionIDs[:len(versionIDs)-maxVersions]

	for start := 0; start < len(pruned); start += pruneVersionBatchSize {
		batch := pruned[start:min(start+pruneVersionBatchSize, len(pruned))]
		if tmp := d.db.
			Where("record_id = ? AND id IN ?", recordID, batch).
			Delete(&RecordVersionDBEntry{}); tmp.Error != nil {
			return nil, goutils.NewSQLError(
				fmt.Sprintf("failed to prune versions of record %s", recordID), tmp.Error, true,
			)
		}
	}

	// Record this event
	if _, err := d.defineNewSystemEvent(
		models.SystemEventTypePruneRecordVersions,
		models.SystemEventRecordVersionsPruned{
			RecordID: entry.ID, RecordName: entry.Name, VersionIDs: pruned,
		},
	); err != nil {
		return nil, goutils.NewRuntimeError(
			fmt.Sprintf("failed to log record '%s' version prune audit event", entry.Name),
			err, true,
		)
	}

	return pruned, nil
}

// ======================================================================================
// Data record versions

/*
NewRecordVersionID generate a new data record version ID

Version IDs are ULIDs, so they sort by creation time.

	@returns new version ID
*/
func NewRecordVersionID() string {
	return ulid.Make().String()
}

/*
DefineNewVersionForRecord define new data record version

The caller assigns the version ID (see NewRecordVersionID) because it is bound into
the value's AEAD associated data, so it must be fixed before the value is encrypted.

If the record has a version limit, the oldest versions past it are pruned in the same
transaction.

	@param ctx context.Context - execution context
	@param record models.Record - the parent data record
	@param versionID string - the ID of the new version
	@param encKey models.EncryptionKey - the encryption key that encrypted the data of
	    this version
	@param value []byte - the encrypted data of this record version
	@param nonce []byte - the encryption nonce
	@param timestamp time.Time - the timestamp of the version
	@returns record version entry
*/
func (d *databaseImpl) DefineNewVersionForRecord(
	_ context.Context,
	record models.Record,
	versionID string,
	encKey models.EncryptionKey,
	value []byte,
	nonce []byte,
	timestamp time.Time,
) (models.RecordVersion, error) {
	if err := d.requireSystemReady(); err != nil {
		return models.RecordVersion{}, err
	}

	newEntry := RecordVersionDBEntry{
		RecordVersion: models.RecordVersion{
			ID:        versionID,
			RecordID:  record.ID,
			EncKeyID:  encKey.ID,
			EncValue:  value,
			EncNonce:  nonce,
			CreatedAt: timestamp,
			UpdatedAt: timestamp,
		},
	}

	if err := d.validator.Struct(&newEntry); err != nil {
		return models.RecordVersion{}, goutils.NewValidationError(
			fmt.Sprintf("new version for record %s is invalid", record.ID), err, true,
		)
	}

	if tmp := d.db.Create(&newEntry); tmp.Error != nil {
		return models.RecordVersion{}, goutils.NewSQLError(
			fmt.Sprintf("new version for record %s insert failed", record.ID), tmp.Error, true,
		)
	}

	if _, err := d.enforceRecordVersionLimit(record.ID); err != nil {
		return models.RecordVersion{}, err
	}

	return newEntry.RecordVersion, nil
}

/*
GetRecordVersion fetch a record version by ID

	@param ctx context.Context - execution context
	@param versionID string - data record version ID
	@returns record version entry
*/
func (d *databaseImpl) GetRecordVersion(
	_ context.Context, versionID string,
) (models.RecordVersion, error) {
	var entry RecordVersionDBEntry
	tmp := d.db.Where("id = ?", versionID).First(&entry)
	return entry.RecordVersion, notFoundOrError(tmp.Error, "record version", versionID)
}

/*
UpdateRecordVersionEncryption replace the encrypted payload of an existing record version

This re-encrypts a version in place during an encryption key rotation: the version keeps
its ID, its parent record and its place in the record's history, and only the encryption
columns change. It is deliberately usable while the system is rotating keys, which is when
the record data API is closed.

	@param ctx context.Context - execution context
	@param versionID string - data record version ID
	@param encKey models.EncryptionKey - the encryption key which encrypted the new value
	@param value []byte - the newly encrypted data of this record version
	@param nonce []byte - the new encryption nonce
	@returns the updated record version entry
*/
func (d *databaseImpl) UpdateRecordVersionEncryption(
	_ context.Context,
	versionID string,
	encKey models.EncryptionKey,
	value []byte,
	nonce []byte,
) (models.RecordVersion, error) {
	var entry RecordVersionDBEntry
	tmp := d.db.Where("id = ?", versionID).First(&entry)
	if err := notFoundOrError(tmp.Error, "record version", versionID); err != nil {
		return models.RecordVersion{}, err
	}

	entry.EncKeyID = encKey.ID
	entry.EncValue = value
	entry.EncNonce = nonce

	if err := d.validator.Struct(&entry); err != nil {
		return models.RecordVersion{}, goutils.NewValidationError(
			fmt.Sprintf("re-encrypted version %s is invalid", versionID), err, true,
		)
	}

	if tmp := d.db.Model(&RecordVersionDBEntry{}).
		Where("id = ?", versionID).
		Updates(map[string]interface{}{
			"enc_key_id": encKey.ID, "enc_value": value, "enc_nonce": nonce,
		}); tmp.Error != nil {
		return models.RecordVersion{}, goutils.NewSQLError(
			fmt.Sprintf("version %s re-encryption update failed", versionID), tmp.Error, true,
		)
	}

	return entry.RecordVersion, nil
}

/*
PurgeRecordVersion destroy one record version

It exists for versions an encryption key rotation cannot decrypt, which block the rotation
and can therefore only be restored from a backup or destroyed. Every purge is audited
because the row is the only record that the data ever existed.

Pruning a record to its version limit is the only other way a version is removed without
its record being removed with it.

	@param ctx context.Context - execution context
	@param versionID string - data record version ID
*/
func (d *databaseImpl) PurgeRecordVersion(_ context.Context, versionID string) error {
	var entry RecordVersionDBEntry
	tmp := d.db.Where("id = ?", versionID).First(&entry)
	if err := notFoundOrError(tmp.Error, "record version", versionID); err != nil {
		return err
	}

	recordEntry, err := d.getRecordEntry(entry.RecordID)
	if err != nil {
		return goutils.NewRuntimeError(
			fmt.Sprintf("failed to fetch record %s", entry.RecordID), err, true,
		)
	}

	if tmp := d.db.Delete(&entry); tmp.Error != nil {
		return goutils.NewSQLError(
			fmt.Sprintf("failed to delete record version %s", versionID), tmp.Error, true,
		)
	}

	// Record this event
	if _, err := d.defineNewSystemEvent(
		models.SystemEventTypePurgeRecordVersion,
		models.SystemEventRecordVersionRelated{
			VersionID: versionID, RecordID: recordEntry.ID, RecordName: recordEntry.Name,
		},
	); err != nil {
		return goutils.NewRuntimeError(
			fmt.Sprintf("failed to log purge record version %s audit event", versionID), err, true,
		)
	}

	return nil
}

/*
ListAllRecordVersions list data record versions

	@param ctx context.Context - execution context
	@param filters RecordVersionQueryFilter - entry listing filter
	@return list of record versions
*/
func (d *databaseImpl) ListAllRecordVersions(
	_ context.Context, filters RecordVersionQueryFilter,
) ([]models.RecordVersion, error) {
	query := d.recordVersionQuery(filters)

	if filters.Limit != nil {
		query = query.Limit(*filters.Limit)
	}
	if filters.Offset != nil {
		query = query.Offset(*filters.Offset)
	}

	query = query.Order("created_at desc")

	var entries []RecordVersionDBEntry
	if tmp := query.Find(&entries); tmp.Error != nil {
		return nil, goutils.NewSQLError("failed to list data record versions", tmp.Error, true)
	}

	result := []models.RecordVersion{}
	for _, entry := range entries {
		result = append(result, entry.RecordVersion)
	}

	return result, nil
}

// recordVersionQuery build the record version query matching a filter's conditions
//
// Paging is not applied here; it means different things to a listing and to a count.
func (d *databaseImpl) recordVersionQuery(filters RecordVersionQueryFilter) *gorm.DB {
	query := d.db.Model(&RecordVersionDBEntry{})

	if filters.TargetRecordID != nil {
		query = query.Where("record_id = ?", *filters.TargetRecordID)
	}

	if filters.TargetEncKeyID != nil {
		query = query.Where("enc_key_id = ?", *filters.TargetEncKeyID)
	}

	return query
}

/*
CountRecordVersions count the data record versions matching a filter

The filter's Limit and Offset are ignored: the count of one page is not a useful number.

	@param ctx context.Context - execution context
	@param filters RecordVersionQueryFilter - entry counting filter
	@returns the number of matching record versions
*/
func (d *databaseImpl) CountRecordVersions(
	_ context.Context, filters RecordVersionQueryFilter,
) (int64, error) {
	var count int64
	if tmp := d.recordVersionQuery(filters).Count(&count); tmp.Error != nil {
		return 0, goutils.NewSQLError("failed to count data record versions", tmp.Error, true)
	}
	return count, nil
}

/*
ListVersionsOfOneRecord list data record versions of a specific record

	@param ctx context.Context - execution context
	@param record models.Record - parent data record
	@param filters RecordVersionQueryFilter - entry listing filter
	@return list of record versions
*/
func (d *databaseImpl) ListVersionsOfOneRecord(
	ctx context.Context, record models.Record, filters RecordVersionQueryFilter,
) ([]models.RecordVersion, error) {
	filters.TargetRecordID = &record.ID
	return d.ListAllRecordVersions(ctx, filters)
}

/*
ListVersionsEncryptedByKey list data record versions encrypted with a specific
encryption key

	@param ctx context.Context - execution context
	@param encKey models.EncryptionKey - the encryption key used
	@param filters RecordVersionQueryFilter - entry listing filter
	@return list of record versions
*/
func (d *databaseImpl) ListVersionsEncryptedByKey(
	ctx context.Context, encKey models.EncryptionKey, filters RecordVersionQueryFilter,
) ([]models.RecordVersion, error) {
	filters.TargetEncKeyID = &encKey.ID
	return d.ListAllRecordVersions(ctx, filters)
}
