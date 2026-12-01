package models

import "time"

// Record a key-value record
type Record struct {
	// ID record ID
	ID string `json:"id" gorm:"column:id;primaryKey;unique" validate:"required,uuid_rfc4122"`

	// Name record name / key
	Name string `json:"name" gorm:"column:name;not null;unique" validate:"required"`

	// MaxVersions the most versions this record keeps; once a new version takes the count
	// past it, the oldest versions are pruned. nil keeps every version.
	MaxVersions *int `json:"max_versions,omitempty" gorm:"column:max_versions;default:null" validate:"omitempty,min=1"`

	// CreatedAt entry creation timestamp
	CreatedAt time.Time `json:"created_at"`
	// UpdatedAt entry update timestamp
	UpdatedAt time.Time `json:"updated_at"`
}

/*
SameVersionLimit whether the record's version limit is the same as the one given

nil means no limit, so no limit is the same as nil, and is never the same as a set limit.
Set limits compare by value, not by pointer.

	@param maxVersions *int - the version limit to compare against
	@returns whether it is the record's version limit
*/
func (r Record) SameVersionLimit(maxVersions *int) bool {
	if r.MaxVersions == nil || maxVersions == nil {
		return r.MaxVersions == nil && maxVersions == nil
	}
	return *r.MaxVersions == *maxVersions
}

// RecordVersion one version of the record value
type RecordVersion struct {
	// ID record version ID
	ID string `json:"id" gorm:"column:id;primaryKey;unique" validate:"required"`

	// RecordID the parent record
	RecordID string `json:"record_id" gorm:"column:record_id;not null;" validate:"required,uuid_rfc4122"`

	// EncKeyID the symmetric encryption key which encrypted this record
	EncKeyID string `json:"enc_key_id" gorm:"column:enc_key_id;not null;" validate:"required,uuid_rfc4122"`

	// EncValue the symmetrically encrypted record value
	EncValue []byte `json:"enc_value" gorm:"column:enc_value;not null;" validate:"required"`
	// EncNonce the encryption nonce used
	EncNonce []byte `json:"enc_nonce" gorm:"column:enc_nonce;not null;" validate:"required"`

	// CreatedAt entry creation timestamp
	CreatedAt time.Time `json:"created_at"`
	// UpdatedAt entry update timestamp
	UpdatedAt time.Time `json:"updated_at"`
}

/*
AssociatedData the AEAD associated data binding this version's cipher text to its row.

The same value must be supplied when decrypting, so a cipher text moved to another
record, version, or encryption key fails authentication. It is not stored.

This is part of the on-disk format: changing it makes every existing version undecryptable.

	@returns the associated data
*/
func (v RecordVersion) AssociatedData() []byte {
	return []byte(v.RecordID + "|" + v.ID + "|" + v.EncKeyID)
}
