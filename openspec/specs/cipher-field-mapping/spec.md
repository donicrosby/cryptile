# cipher-field-mapping Specification

## Purpose

Defines how the Vaultwarden backend maps the ciphers of a sync payload into
the flat secret field bag a `get` ref selects from: every cipher type with
its stable field names, Login URI array handling, notes and custom fields,
the rule that a present field always carries a decrypted non-empty value,
and tolerance of `null` where the payload shape implies an array.

## Requirements

### Requirement: Map all Vaultwarden cipher types

The system SHALL map every cipher type the Vaultwarden sync API emits —
Login (1), Secure Note (2), Card (3), Identity (4), SSH Key (5) — into
the flat secret field bag, such that a `get` ref can select each field
by the documented stable name.

#### Scenario: Card item fields
- WHEN the sync payload contains a Card cipher
- THEN the mapped secret exposes `cardholder_name`, `number`, `brand`,
  `exp_month`, `exp_year`, and `code` fields with decrypted values

#### Scenario: Identity item fields
- WHEN the sync payload contains an Identity cipher
- THEN the mapped secret exposes `title`, `first_name`, `middle_name`,
  `last_name`, `address1`, `address2`, `address3`, `city`, `state`,
  `postal_code`, `country`, `phone`, `email`, `ssn`, `username`,
  `company`, `license_number`, and `passport_number` fields

#### Scenario: SSH key item fields
- WHEN the sync payload contains an SSH Key cipher
- THEN the mapped secret exposes `private_key`, `public_key`, and
  `key_fingerprint` fields

#### Scenario: Secure note item
- WHEN the sync payload contains a Secure Note cipher
- THEN the mapped secret exposes `notes`

### Requirement: Login URI array handling

The system SHALL parse the `uris` array the API emits (not the singular
`uri` key), expose the first entry as field `uri`, and when more than
one entry exists expose `uris` as all entries joined by newlines.

#### Scenario: Single URI
- WHEN a Login cipher has exactly one URI entry
- THEN field `uri` holds its decrypted value and no `uris` field exists

#### Scenario: Multiple URIs
- WHEN a Login cipher has three URI entries
- THEN field `uri` holds the first and `uris` holds all three joined by
  newline in order

### Requirement: Notes and custom fields for every type

The system SHALL map `notes` and decrypted custom fields for ciphers of
every type, not only Login ciphers.

#### Scenario: Custom field on a card
- WHEN a Card cipher carries a custom field named `pin`
- THEN the mapped secret exposes field `pin` alongside the built-in card
  fields

### Requirement: Field presence implies value

The system SHALL omit a field from the mapped secret when the source
data block is absent or its encrypted string is empty; a present field
name always denotes a decrypted, non-empty value.

#### Scenario: Card without brand
- WHEN a Card cipher omits the encrypted brand string
- THEN the mapped secret has no `brand` field

### Requirement: Sync payload tolerates null collections and fields

The sync-path deserialization SHALL treat a JSON `null` present where a
sequence is expected — sync `ciphers`, profile `organizations`, cipher
`fields`, login `uris`, and the `/api/collections` envelope's `data` —
as that sequence's empty default instead of failing the response parse,
because Vaultwarden emits present-as-null for empty collections where
the shape implies an array. A null in these members SHALL NOT surface as
a malformed-response error.

#### Scenario: sync body with null collections parses fully

- WHEN a sync body carries `"ciphers": null`, a profile with
  `"organizations": null`, a cipher with `"fields": null`, and a login
  with `"uris": null`
- THEN the payload parses fully and each null member is the empty
  default, exactly as if it were absent

#### Scenario: collections envelope with null data

- WHEN `/api/collections` returns `{"data": null}`
- THEN the parse yields an empty collection list instead of a
  malformed-response error

### Requirement: Absent sync payload members keep the empty default

Members that are absent SHALL keep the existing empty default.

#### Scenario: absent members unchanged

- WHEN any of these members is absent rather than null
- THEN deserialization behaves exactly as before this requirement
