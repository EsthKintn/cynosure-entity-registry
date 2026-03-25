;; Cynosure Entity Registry

;; System fault and constraint violation codes
(define-constant ERR_INSUFFICIENT_AUTHORITY (err u400))
(define-constant ERR_ENTITY_LOOKUP_FAILED (err u401))
(define-constant ERR_ENTITY_ALREADY_REGISTERED (err u402))
(define-constant ERR_INVALID_STRING_BOUNDS (err u403))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u404))
(define-constant ERR_AUTHENTICATION_REJECTED (err u405))
(define-constant ERR_CERTIFIER_STATUS_INVALID (err u406))
(define-constant ERR_CATEGORY_FORMAT_ERROR (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))
(define-constant ERR_SYSTEM_SUSPENDED (err u409))

;; Primary contract principals for access control
(define-constant PROTOCOL_ADMINISTRATOR contract-caller)
(define-constant TRANSACTION_INITIATOR tx-sender)

;; State machine variables for system coordination
(define-data-var emergency-lockdown-enabled bool false)
(define-data-var system-active-status bool true)
(define-data-var global-record-counter uint u0)

;; Structured repository for entity verification records
(define-map permanent-record-vault
  { record-identifier: uint }
  {
    entity-reference-code: (string-ascii 64),
    responsible-validator: principal,
    data-payload-size: uint,
    creation-block-height: uint,
    descriptive-metadata: (string-ascii 128),
    categorical-labels: (list 10 (string-ascii 32)),
    priority-level: uint,
    integrity-checksum: uint
  }
)

;; Certifier credential and domain expertise mapping
(define-map validator-registry
  { validator-principal: principal }
  {
    certification-status: bool,
    domain-expertise-codes: (list 5 (string-ascii 16)),
    issuing-authority: principal,
    certification-expiry-block: uint
  }
)

;; Time-bound authorization ledger for controlled access
(define-map permissions-ledger
  { record-identifier: uint, requester-principal: principal }
  { 
    permission-granted: bool,
    authorization-level: uint,
    expiration-block-height: uint
  }
)

;; Immutable audit trail for all system operations
(define-map activity-chronicle
  { event-index: uint }
  {
    affected-record-id: uint,
    operation-type: (string-ascii 32),
    executing-principal: principal,
    execution-block-height: uint,
    operation-successful: bool
  }
)

;; Register new verified entity record with complete metadata
(define-public (create-permanent-record 
  (entity-reference-code (string-ascii 64))
  (descriptive-metadata (string-ascii 128))
  (categorical-labels (list 10 (string-ascii 32)))
  (priority-level uint))
  (let
    (
      (new-record-id (+ (var-get global-record-counter) u1))
      (creation-timestamp block-height)
      (combined-payload-size (+ (len entity-reference-code) (len descriptive-metadata)))
      (validator-credentials (map-get? validator-registry { validator-principal: tx-sender }))
    )
    ;; Emergency override and system status validation
    (asserts! (not (var-get emergency-lockdown-enabled)) ERR_INSUFFICIENT_AUTHORITY)
    (asserts! (var-get system-active-status) ERR_SYSTEM_SUSPENDED)
    (asserts! (is-some validator-credentials) ERR_CERTIFIER_STATUS_INVALID)

    ;; Reference identifier structural validation
    (asserts! (not (is-eq entity-reference-code "")) ERR_INVALID_STRING_BOUNDS)
    (asserts! (and (>= (len entity-reference-code) u3) (<= (len entity-reference-code) u64)) ERR_INVALID_STRING_BOUNDS)

    ;; Metadata content requirements
    (asserts! (not (is-eq descriptive-metadata "")) ERR_INVALID_STRING_BOUNDS)
    (asserts! (and (>= (len descriptive-metadata) u5) (<= (len descriptive-metadata) u128)) ERR_INVALID_STRING_BOUNDS)

    ;; Taxonomy label array validation
    (asserts! (> (len categorical-labels) u0) ERR_CATEGORY_FORMAT_ERROR)
    (asserts! (fold accumulate-label-validation categorical-labels true) ERR_CATEGORY_FORMAT_ERROR)

    ;; Urgency classification bounds check
    (asserts! (validate-priority-range priority-level) ERR_VALUE_OUT_OF_RANGE)

    ;; Total payload capacity enforcement
    (asserts! (<= combined-payload-size u1000) ERR_VALUE_OUT_OF_RANGE)

    ;; Record creation event documentation
    (map-insert activity-chronicle
      { event-index: new-record-id }
      {
        affected-record-id: new-record-id,
        operation-type: "RECORD_CREATION",
        executing-principal: tx-sender,
        execution-block-height: creation-timestamp,
        operation-successful: true
      }
    )

    ;; Increment global entity counter
    (var-set global-record-counter new-record-id)

    ;; Return newly assigned identifier
    (ok new-record-id)
  )
)


;; Compute data integrity fingerprint from input parameters
(define-private (calculate-integrity-hash (reference-code (string-ascii 64)) (payload-size uint))
  (+ (len reference-code) payload-size)
)

;; Retrieve stored payload size metric for given entity
(define-private (extract-record-size (record-identifier uint))
  (let
    (
      (vault-entry (map-get? permanent-record-vault { record-identifier: record-identifier }))
    )
    (match vault-entry
      record-object (get data-payload-size record-object)
      u0
    )
  )
)

;; Confirm entity record exists in persistent storage
(define-private (verify-record-presence (record-identifier uint))
  (begin
    (asserts! (> record-identifier u0) false)
    (is-some (map-get? permanent-record-vault { record-identifier: record-identifier }))
  )
)

;; Validate urgency metric falls within acceptable bounds
(define-private (validate-priority-range (priority-value uint))
  (and (>= priority-value u1) (<= priority-value u5))
)

;; Verify individual taxonomy label meets structural requirements
(define-private (validate-label-structure (label-item (string-ascii 32)))
  (and 
    (>= (len label-item) u1)
    (<= (len label-item) u32)
    (not (is-eq label-item ""))
  )
)

;; Aggregation function for validating label collections
(define-private (accumulate-label-validation (current-label (string-ascii 32)) (accumulator-state bool))
  (and accumulator-state (validate-label-structure current-label))
)

;; Check if requester holds valid time-bound access to entity
(define-private (verify-current-authorization (record-identifier uint) (requester-principal principal))
  (let
    (
      (permission-entry (map-get? permissions-ledger 
        { record-identifier: record-identifier, requester-principal: requester-principal }))
    )
    (match permission-entry
      access-data
        (and 
          (get permission-granted access-data)
          (> (get expiration-block-height access-data) block-height)
        )
      false
    )
  )
)

;; Validate certifier authority over specific entity record
(define-private (confirm-validator-authority (record-identifier uint) (validator-principal principal))
  (let
    (
      (record-data (map-get? permanent-record-vault { record-identifier: record-identifier }))
    )
    (match record-data
      vault-entry 
        (and 
          (is-eq (get responsible-validator vault-entry) validator-principal)
          (is-some (map-get? validator-registry { validator-principal: validator-principal }))
        )
      false
    )
  )
)

;; Reassign entity custodianship to alternate certifier
(define-public (transfer-record-ownership (record-identifier uint) (successor-validator-principal principal))
  (let
    (
      (current-record (unwrap! (map-get? permanent-record-vault { record-identifier: record-identifier }) ERR_ENTITY_LOOKUP_FAILED))
      (transfer-timestamp block-height)
    )
    ;; System operational state verification
    (asserts! (var-get system-active-status) ERR_SYSTEM_SUSPENDED)
    (asserts! (verify-record-presence record-identifier) ERR_ENTITY_LOOKUP_FAILED)
    (asserts! (is-eq (get responsible-validator current-record) tx-sender) ERR_AUTHENTICATION_REJECTED)

    ;; Update custodianship in permanent vault
    (map-set permanent-record-vault
      { record-identifier: record-identifier }
      (merge current-record { responsible-validator: successor-validator-principal })
    )

    ;; Append transfer event to audit chronicle
    (map-insert activity-chronicle
      { event-index: (+ record-identifier u1000000) }
      {
        affected-record-id: record-identifier,
        operation-type: "CUSTODIANSHIP_TRANSFER",
        executing-principal: tx-sender,
        execution-block-height: transfer-timestamp,
        operation-successful: true
      }
    )

    (ok true)
  )
)

;; Issue time-limited override permissions for critical scenarios
(define-public (grant-emergency-access 
  (record-identifier uint) 
  (emergency-validator-principal principal)
  (justification-text (string-ascii 64))
  (access-window-blocks uint))
  (let
    (
      (vault-record (unwrap! (map-get? permanent-record-vault { record-identifier: record-identifier }) ERR_ENTITY_LOOKUP_FAILED))
      (validator-credentials (unwrap! (map-get? validator-registry { validator-principal: emergency-validator-principal }) ERR_CERTIFIER_STATUS_INVALID))
      (timestamp-current block-height)
      (timestamp-expiration (+ block-height access-window-blocks))
      (audit-event-id (+ record-identifier u3000000))
      (primary-validator (get responsible-validator vault-record))
    )
    ;; Lockdown and operational status checks
    (asserts! (not (var-get emergency-lockdown-enabled)) ERR_INSUFFICIENT_AUTHORITY)
    (asserts! (var-get system-active-status) ERR_SYSTEM_SUSPENDED)

    ;; Entity presence and certifier credential validation
    (asserts! (verify-record-presence record-identifier) ERR_ENTITY_LOOKUP_FAILED)
    (asserts! (get certification-status validator-credentials) ERR_CERTIFIER_STATUS_INVALID)
    (asserts! (> (get certification-expiry-block validator-credentials) block-height) ERR_CERTIFIER_STATUS_INVALID)

    ;; Justification documentation requirements
    (asserts! (not (is-eq justification-text "")) ERR_INVALID_STRING_BOUNDS)
    (asserts! (and (>= (len justification-text) u10) (<= (len justification-text) u64)) ERR_INVALID_STRING_BOUNDS)

    ;; Temporal access window constraints
    (asserts! (and (>= access-window-blocks u144) (<= access-window-blocks u1440)) ERR_VALUE_OUT_OF_RANGE)

    ;; Prevent self-authorization conflicts
    (asserts! (not (is-eq tx-sender primary-validator)) ERR_AUTHENTICATION_REJECTED)

    ;; Persist override event in audit log
    (map-insert activity-chronicle
      { event-index: audit-event-id }
      {
        affected-record-id: record-identifier,
        operation-type: "EMERGENCY_OVERRIDE",
        executing-principal: tx-sender,
        execution-block-height: timestamp-current,
        operation-successful: true
      }
    )

    ;; Return comprehensive override authorization details
    (ok {
      emergency-access-granted: true,
      authorized-medical-authority: emergency-validator-principal,
      access-expiration-block: timestamp-expiration,
      original-responsible-authority: primary-validator,
      emergency-timestamp: timestamp-current,
      override-operation-id: audit-event-id
    })
  )
)

