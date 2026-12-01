package haven_test

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/alwitt/goutils"
	"github.com/alwitt/haven"
	"github.com/alwitt/haven/db"
	"github.com/alwitt/haven/models"
	"github.com/apex/log"
	"github.com/google/uuid"
	"github.com/oklog/ulid/v2"
	"github.com/stretchr/testify/assert"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// TestProtectedKVStoreEndToEnd performs a full end‑to‑end test of the
// ProtectedKVStore.  The flow closely mirrors the integration tests for the
// encryption key APIs – a temporary SQLite database is created, the
// `haven.NewProtectedKVStore` constructor is exercised, and key/value
// records are written, read, updated, and finally deleted.
func TestProtectedKVStoreEndToEnd(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	// ------------------------------------------------------------------
	// 1. Create a temporary SQLite database
	// ------------------------------------------------------------------
	ctx := context.Background()

	testDB := fmt.Sprintf("/tmp/haven_ut_%s.db", ulid.Make().String())
	dbClient, err := db.NewConnection(db.GetSqliteDialector(testDB), logger.Error)
	assert.Nil(err)

	// Create tables
	assert.Nil(dbClient.RunSQLInTransaction(ctx, db.DefineTables))

	// ------------------------------------------------------------------
	// 2. Load RSA key files, using a certificate that must verify against a CA chain
	// ------------------------------------------------------------------
	certFile, err := filepath.Abs("./test/certs/user-intermediate.crt")
	assert.Nil(err)
	keyFile, err := filepath.Abs("./test/certs/user-intermediate.key")
	assert.Nil(err)
	caCertFile, err := filepath.Abs("./test/certs/ca-chain.crt")
	assert.Nil(err)

	storeParams := haven.ProtectedKVStoreParams{
		DBDialector:          db.GetSqliteDialector(testDB),
		DBLogLevel:           logger.Error,
		PrimaryRSACertFile:   certFile,
		PrimaryRSAKeyFile:    keyFile,
		PrimaryRSACACertFile: &caCertFile,
		KeyCacheTTL:          time.Minute,
	}

	// ------------------------------------------------------------------
	// 3. Initialize the system, then create the protected KV store
	// ------------------------------------------------------------------
	// The record data API is closed until a maintenance action mints the first encryption
	// key and opens the system for normal operation.
	runner, _, err := haven.NewMaintenanceRunner(ctx, storeParams, 0)
	assert.Nil(err)
	assert.Nil(runner.Initialize(ctx))

	store, _, err := haven.NewProtectedKVStore(ctx, storeParams)
	assert.Nil(err)

	// ------------------------------------------------------------------
	// 4. Record the first key/value pair
	// ------------------------------------------------------------------
	keyName := "testkey1"
	value1 := []byte(uuid.NewString())
	timestamp1 := time.Now()

	rec, ver1, err := store.RecordKeyValue(ctx, keyName, value1, timestamp1, nil, nil)
	assert.Nil(err)
	assert.NotEmpty(rec.ID)
	assert.NotEmpty(ver1.ID)

	// ------------------------------------------------------------------
	// 5. List versions – should return exactly one entry
	// ------------------------------------------------------------------
	_, versions, err := store.ListKeyVersions(ctx, keyName, nil)
	assert.Nil(err)
	assert.Len(versions, 1)
	assert.Equal(ver1.ID, versions[0].ID)

	// ------------------------------------------------------------------
	// 6. Fetch value by version ID and verify it matches the original
	// ------------------------------------------------------------------
	retrieved, err := store.GetValueOfKeyAtVersionID(ctx, ver1.ID, nil)
	assert.Nil(err)
	assert.Equal(value1, retrieved)

	// ------------------------------------------------------------------
	// 7. Record a second version for the same key
	// ------------------------------------------------------------------
	value2 := []byte(uuid.NewString())
	_, ver2, err := store.RecordKeyValue(ctx, keyName, value2, time.Now(), nil, nil)
	assert.Nil(err)

	// The record ID should be unchanged
	assert.Equal(rec.ID, ver2.RecordID)

	// ------------------------------------------------------------------
	// 8. List versions again – should return two entries
	// ------------------------------------------------------------------
	_, versions, err = store.ListKeyVersions(ctx, keyName, nil)
	assert.Nil(err)
	assert.Len(versions, 2)

	// Verify that both version IDs are present
	ids := map[string]bool{versions[0].ID: true, versions[1].ID: true}
	assert.True(ids[ver1.ID])
	assert.True(ids[ver2.ID])

	// ------------------------------------------------------------------
	// 9. Fetch the second value using the RecordVersion object
	// ------------------------------------------------------------------
	retrieved2, err := store.GetValueOfKeyAtVersion(ctx, ver2, nil)
	assert.Nil(err)
	assert.Equal(value2, retrieved2)

	// ------------------------------------------------------------------
	// 10. Delete the key
	// ------------------------------------------------------------------
	assert.Nil(store.DeleteKey(ctx, keyName, nil))

	// ------------------------------------------------------------------
	// 11. Attempt to list versions again – should fail
	// ------------------------------------------------------------------
	_, _, err = store.ListKeyVersions(ctx, keyName, nil)
	assert.Error(err)
}

// TestProtectedKVStoreRowBinding verifies a version's cipher text is bound to its row.
// It simulates an attacker with write access to the table by swapping the encrypted
// value and nonce between rows with raw SQL, and expects decryption to fail afterwards.
func TestProtectedKVStoreRowBinding(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	ctx := context.Background()

	testDB := fmt.Sprintf("/tmp/haven_ut_%s.db", ulid.Make().String())
	dbClient, err := db.NewConnection(db.GetSqliteDialector(testDB), logger.Error)
	assert.Nil(err)
	assert.Nil(dbClient.RunSQLInTransaction(ctx, db.DefineTables))

	certFile, err := filepath.Abs("./test/certs/self-signed.crt")
	assert.Nil(err)
	keyFile, err := filepath.Abs("./test/certs/self-signed.key")
	assert.Nil(err)

	storeParams := haven.ProtectedKVStoreParams{
		DBDialector:        db.GetSqliteDialector(testDB),
		DBLogLevel:         logger.Error,
		PrimaryRSACertFile: certFile,
		PrimaryRSAKeyFile:  keyFile,
		KeyCacheTTL:        time.Minute,
	}

	// The record data API is closed until a maintenance action opens the system
	runner, _, err := haven.NewMaintenanceRunner(ctx, storeParams, 0)
	assert.Nil(err)
	assert.Nil(runner.Initialize(ctx))

	store, _, err := haven.NewProtectedKVStore(ctx, storeParams)
	assert.Nil(err)

	// ------------------------------------------------------------------
	// 1. Two versions of key A, one version of key B
	// ------------------------------------------------------------------
	valueA1 := []byte(uuid.NewString())
	_, verA1, err := store.RecordKeyValue(ctx, "keyA", valueA1, time.Now(), nil, nil)
	assert.Nil(err)
	valueA2 := []byte(uuid.NewString())
	_, verA2, err := store.RecordKeyValue(ctx, "keyA", valueA2, time.Now(), nil, nil)
	assert.Nil(err)
	valueB1 := []byte(uuid.NewString())
	_, verB1, err := store.RecordKeyValue(ctx, "keyB", valueB1, time.Now(), nil, nil)
	assert.Nil(err)

	for _, entry := range []struct {
		versionID string
		value     []byte
	}{
		{versionID: verA1.ID, value: valueA1},
		{versionID: verA2.ID, value: valueA2},
		{versionID: verB1.ID, value: valueB1},
	} {
		retrieved, err := store.GetValueOfKeyAtVersionID(ctx, entry.versionID, nil)
		assert.Nil(err)
		assert.Equal(entry.value, retrieved)
	}

	// swapVersionPayload exchanges the encrypted value and nonce between two version rows
	swapVersionPayload := func(versionID1, versionID2 string) error {
		return dbClient.RunSQLInTransaction(ctx, func(_ context.Context, tx *gorm.DB) error {
			var rows []struct {
				ID       string
				EncValue []byte
				EncNonce []byte
			}
			if err := tx.Table("record_versions").
				Select("id", "enc_value", "enc_nonce").
				Where("id IN ?", []string{versionID1, versionID2}).
				Find(&rows).Error; err != nil {
				return err
			}
			if len(rows) != 2 {
				return fmt.Errorf("expected 2 rows, found %d", len(rows))
			}
			for i := range 2 {
				other := rows[1-i]
				if err := tx.Table("record_versions").
					Where("id = ?", rows[i].ID).
					Updates(map[string]any{
						"enc_value": other.EncValue, "enc_nonce": other.EncNonce,
					}).Error; err != nil {
					return err
				}
			}
			return nil
		})
	}

	// ------------------------------------------------------------------
	// 2. Swap payloads between two versions of the same key
	// ------------------------------------------------------------------
	assert.Nil(swapVersionPayload(verA1.ID, verA2.ID))
	_, err = store.GetValueOfKeyAtVersionID(ctx, verA1.ID, nil)
	assert.Error(err)
	_, err = store.GetValueOfKeyAtVersionID(ctx, verA2.ID, nil)
	assert.Error(err)
	// Untouched row still reads
	retrieved, err := store.GetValueOfKeyAtVersionID(ctx, verB1.ID, nil)
	assert.Nil(err)
	assert.Equal(valueB1, retrieved)

	// ------------------------------------------------------------------
	// 3. Swap payloads between versions of different keys
	// ------------------------------------------------------------------
	assert.Nil(swapVersionPayload(verA1.ID, verB1.ID))
	_, err = store.GetValueOfKeyAtVersionID(ctx, verA1.ID, nil)
	assert.Error(err)
	_, err = store.GetValueOfKeyAtVersionID(ctx, verB1.ID, nil)
	assert.Error(err)
}

// TestProtectedKVStoreVersionLimit verifies that a key's version limit, set through the KV
// store, bounds the history the key keeps, and that every version it keeps still decrypts.
func TestProtectedKVStoreVersionLimit(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	ctx := context.Background()

	testDB := fmt.Sprintf("/tmp/haven_ut_%s.db", ulid.Make().String())
	setupClient, err := db.NewConnection(db.GetSqliteDialector(testDB), logger.Error)
	assert.Nil(err)
	assert.Nil(setupClient.RunSQLInTransaction(ctx, db.DefineTables))

	certFile, err := filepath.Abs("./test/certs/user-intermediate.crt")
	assert.Nil(err)
	keyFile, err := filepath.Abs("./test/certs/user-intermediate.key")
	assert.Nil(err)

	storeParams := haven.ProtectedKVStoreParams{
		DBDialector:        db.GetSqliteDialector(testDB),
		DBLogLevel:         logger.Error,
		PrimaryRSACertFile: certFile,
		PrimaryRSAKeyFile:  keyFile,
		KeyCacheTTL:        time.Minute,
	}

	runner, _, err := haven.NewMaintenanceRunner(ctx, storeParams, 0)
	assert.Nil(err)
	assert.Nil(runner.Initialize(ctx))

	kvStore, _, err := haven.NewProtectedKVStore(ctx, storeParams)
	assert.Nil(err)

	values := map[string][]byte{}

	// record write a new value for a key, returning the record and the new version's ID
	record := func(key string, maxVersions *int) (models.Record, string) {
		value := []byte(uuid.NewString())
		entry, version, err := kvStore.RecordKeyValue(ctx, key, value, time.Now(), maxVersions, nil)
		assert.Nil(err)
		values[version.ID] = value
		return entry, version.ID
	}

	// checkKept assert a key holds only the newest `keep` of the versions written to it,
	// that each of those still decrypts, and that every older one is gone
	checkKept := func(key string, written []string, keep int) {
		_, versions, err := kvStore.ListKeyVersions(ctx, key, nil)
		assert.Nil(err)

		kept := []string{}
		for _, version := range versions {
			kept = append(kept, version.ID)

			plainText, err := kvStore.GetValueOfKeyAtVersion(ctx, version, nil)
			assert.Nil(err)
			assert.Equal(values[version.ID], plainText)
		}
		assert.ElementsMatch(written[len(written)-keep:], kept)

		for _, versionID := range written[:len(written)-keep] {
			_, err := kvStore.GetValueOfKeyAtVersionID(ctx, versionID, nil)
			assert.ErrorAs(err, &goutils.NotFoundError{})
		}
	}

	one, two := 1, 2

	// Case 0: a key created with a limit keeps only its newest versions
	{
		key := uuid.NewString()
		written := []string{}
		for idx := 0; idx < 3; idx++ {
			entry, versionID := record(key, &two)
			written = append(written, versionID)
			if assert.NotNil(entry.MaxVersions) {
				assert.Equal(2, *entry.MaxVersions)
			}
		}
		checkKept(key, written, 2)
	}

	// Case 1: a key's limit can be set, kept, lowered and removed
	{
		key := uuid.NewString()
		written := []string{}
		for idx := 0; idx < 3; idx++ {
			_, versionID := record(key, nil)
			written = append(written, versionID)
		}
		checkKept(key, written, 3)

		// Setting a limit prunes at once
		updated, err := kvStore.UpdateMaxKeyVersions(ctx, key, &two, nil)
		assert.Nil(err)
		if assert.NotNil(updated.MaxVersions) {
			assert.Equal(2, *updated.MaxVersions)
		}
		checkKept(key, written, 2)

		// A write without a limit keeps the one the key has
		entry, versionID := record(key, nil)
		written = append(written, versionID)
		if assert.NotNil(entry.MaxVersions) {
			assert.Equal(2, *entry.MaxVersions)
		}
		checkKept(key, written, 2)

		// A write with a different limit changes it before the value is written
		entry, versionID = record(key, &one)
		written = append(written, versionID)
		if assert.NotNil(entry.MaxVersions) {
			assert.Equal(1, *entry.MaxVersions)
		}
		checkKept(key, written, 1)

		// Removing the limit keeps everything written after it
		updated, err = kvStore.UpdateMaxKeyVersions(ctx, key, nil, nil)
		assert.Nil(err)
		assert.Nil(updated.MaxVersions)
		for idx := 0; idx < 2; idx++ {
			_, versionID := record(key, nil)
			written = append(written, versionID)
		}
		checkKept(key, written, 3)
	}

	// Case 2: a limit below 1 is refused, and the key is not created
	{
		key := uuid.NewString()
		zero := 0
		_, _, err := kvStore.RecordKeyValue(
			ctx, key, []byte(uuid.NewString()), time.Now(), &zero, nil,
		)
		assert.ErrorAs(err, &models.KVStoreError{})
		assert.ErrorAs(err, &goutils.ValidationError{})

		_, _, err = kvStore.ListKeyVersions(ctx, key, nil)
		assert.ErrorAs(err, &goutils.NotFoundError{})
	}

	// Case 3: changing the limit of an unknown key reports it as not found
	{
		_, err := kvStore.UpdateMaxKeyVersions(ctx, uuid.NewString(), &two, nil)
		assert.ErrorAs(err, &models.KVStoreError{})
		assert.ErrorAs(err, &goutils.NotFoundError{})
	}
}

// TestProtectedKVStoreRenameKey verifies that renaming a key through the KV store keeps its
// record, version limit and versions, that every version still decrypts under the new name,
// and that a name already in use is refused.
func TestProtectedKVStoreRenameKey(t *testing.T) {
	assert := assert.New(t)
	log.SetLevel(log.DebugLevel)

	ctx := context.Background()

	testDB := fmt.Sprintf("/tmp/haven_ut_%s.db", ulid.Make().String())
	setupClient, err := db.NewConnection(db.GetSqliteDialector(testDB), logger.Error)
	assert.Nil(err)
	assert.Nil(setupClient.RunSQLInTransaction(ctx, db.DefineTables))

	certFile, err := filepath.Abs("./test/certs/user-intermediate.crt")
	assert.Nil(err)
	keyFile, err := filepath.Abs("./test/certs/user-intermediate.key")
	assert.Nil(err)

	storeParams := haven.ProtectedKVStoreParams{
		DBDialector:        db.GetSqliteDialector(testDB),
		DBLogLevel:         logger.Error,
		PrimaryRSACertFile: certFile,
		PrimaryRSAKeyFile:  keyFile,
		KeyCacheTTL:        time.Minute,
	}

	runner, _, err := haven.NewMaintenanceRunner(ctx, storeParams, 0)
	assert.Nil(err)
	assert.Nil(runner.Initialize(ctx))

	kvStore, _, err := haven.NewProtectedKVStore(ctx, storeParams)
	assert.Nil(err)

	values := map[string][]byte{}

	// record write a new value for a key, returning the record and the new version's ID
	record := func(key string, maxVersions *int) (models.Record, string) {
		value := []byte(uuid.NewString())
		entry, version, err := kvStore.RecordKeyValue(ctx, key, value, time.Now(), maxVersions, nil)
		assert.Nil(err)
		values[version.ID] = value
		return entry, version.ID
	}

	// keptVersions the IDs of a key's versions, after checking each one still decrypts
	keptVersions := func(key string) []string {
		_, versions, err := kvStore.ListKeyVersions(ctx, key, nil)
		assert.Nil(err)

		kept := []string{}
		for _, version := range versions {
			kept = append(kept, version.ID)

			plainText, err := kvStore.GetValueOfKeyAtVersion(ctx, version, nil)
			assert.Nil(err)
			assert.Equal(values[version.ID], plainText)
		}
		return kept
	}

	two := 2
	oldKey := uuid.NewString()
	newKey := uuid.NewString()

	original, firstVersion := record(oldKey, &two)
	_, secondVersion := record(oldKey, nil)
	written := []string{firstVersion, secondVersion}

	// Case 0: a rename keeps the record and its version limit
	{
		renamed, err := kvStore.RenameKey(ctx, oldKey, newKey, nil)
		assert.Nil(err)
		assert.Equal(original.ID, renamed.ID)
		assert.Equal(newKey, renamed.Name)
		if assert.NotNil(renamed.MaxVersions) {
			assert.Equal(2, *renamed.MaxVersions)
		}
	}

	// Case 1: every version is found under the new name, and still decrypts
	{
		assert.ElementsMatch(written, keptVersions(newKey))

		_, _, err := kvStore.ListKeyVersions(ctx, oldKey, nil)
		assert.ErrorAs(err, &goutils.NotFoundError{})
	}

	// Case 2: writes under the new name extend the same record, within its limit
	{
		entry, versionID := record(newKey, nil)
		written = append(written, versionID)
		assert.Equal(original.ID, entry.ID)
		assert.ElementsMatch(written[1:], keptVersions(newKey))
	}

	// Case 3: the old name is free for a new key
	{
		entry, _ := record(oldKey, nil)
		assert.NotEqual(original.ID, entry.ID)
	}

	// Case 4: a name already in use is refused, and the key keeps its name
	{
		_, err := kvStore.RenameKey(ctx, newKey, oldKey, nil)
		assert.ErrorAs(err, &models.KVStoreError{})
		assert.ErrorAs(err, &goutils.ConsistencyError{})
		assert.ElementsMatch(written[1:], keptVersions(newKey))
	}

	// Case 5: renaming a key to the name it already has changes nothing
	{
		renamed, err := kvStore.RenameKey(ctx, newKey, newKey, nil)
		assert.Nil(err)
		assert.Equal(original.ID, renamed.ID)
		assert.Equal(newKey, renamed.Name)
	}

	// Case 6: renaming an unknown key reports it as not found
	{
		_, err := kvStore.RenameKey(ctx, uuid.NewString(), uuid.NewString(), nil)
		assert.ErrorAs(err, &models.KVStoreError{})
		assert.ErrorAs(err, &goutils.NotFoundError{})
	}
}
