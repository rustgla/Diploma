;; Diploma - Academic Credential Vault
;; Universities issue tamper-proof degrees and transcripts that employers verify in one click.

;; ------------------------------------------------------------
;; Constants
;; ------------------------------------------------------------

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED          (err u100))
(define-constant ERR-UNIVERSITY-NOT-FOUND    (err u101))
(define-constant ERR-UNIVERSITY-EXISTS       (err u102))
(define-constant ERR-UNIVERSITY-INACTIVE     (err u103))
(define-constant ERR-CREDENTIAL-NOT-FOUND    (err u104))
(define-constant ERR-CREDENTIAL-EXISTS       (err u105))
(define-constant ERR-CREDENTIAL-REVOKED      (err u106))
(define-constant ERR-INVALID-PARAMS          (err u107))
(define-constant ERR-NOT-GRADUATE            (err u108))
(define-constant ERR-TRANSCRIPT-NOT-FOUND    (err u109))

;; Credential types
(define-constant CREDENTIAL-TYPE-DEGREE      u1)
(define-constant CREDENTIAL-TYPE-CERTIFICATE u2)
(define-constant CREDENTIAL-TYPE-DIPLOMA     u3)
(define-constant CREDENTIAL-TYPE-TRANSCRIPT  u4)

;; Credential status
(define-constant STATUS-ACTIVE               u1)
(define-constant STATUS-REVOKED              u2)
(define-constant STATUS-EXPIRED              u3)

;; ------------------------------------------------------------
;; Data vars
;; ------------------------------------------------------------

(define-data-var university-nonce uint u0)
(define-data-var credential-nonce uint u0)

;; ------------------------------------------------------------
;; Data maps
;; ------------------------------------------------------------

;; Registry of accredited universities
(define-map universities
  { university-id: uint }
  {
    name:           (string-ascii 128),
    country:        (string-ascii 64),
    accreditation:  (string-ascii 64),
    admin:          principal,
    is-active:      bool,
    registered-at:  uint,
    total-issued:   uint
  }
)

;; Map university admin principal -> university-id (for lookups)
(define-map university-by-admin
  { admin: principal }
  { university-id: uint }
)

;; Credential (degree / certificate / diploma)
(define-map credentials
  { credential-id: uint }
  {
    university-id:   uint,
    graduate:        principal,
    credential-type: uint,
    degree-name:     (string-ascii 128),
    major:           (string-ascii 128),
    graduation-year: uint,
    honors:          (string-ascii 64),
    document-hash:   (buff 32),
    issued-at:       uint,
    status:          uint,
    revocation-note: (string-ascii 256)
  }
)

;; Index: graduate -> list of credential IDs (up to 20)
(define-map graduate-credentials
  { graduate: principal }
  { credential-ids: (list 20 uint) }
)

;; Index: university-id -> list of credential IDs (up to 500)
(define-map university-credentials
  { university-id: uint }
  { credential-ids: (list 500 uint) }
)

;; Transcript records tied to a credential
(define-map transcripts
  { credential-id: uint }
  {
    gpa:             (string-ascii 8),
    credits:         uint,
    transcript-hash: (buff 32),
    added-at:        uint
  }
)

;; Employer verification log
(define-map verification-log
  { credential-id: uint, verifier: principal }
  {
    verified-at: uint,
    note:        (string-ascii 256)
  }
)

;; ------------------------------------------------------------
;; Private helpers
;; ------------------------------------------------------------

(define-private (is-contract-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (get-university-id-for-admin (admin principal))
  (map-get? university-by-admin { admin: admin })
)

(define-private (is-university-admin (university-id uint))
  (match (map-get? universities { university-id: university-id })
    uni (is-eq tx-sender (get admin uni))
    false
  )
)

;; Append a credential-id to a graduate's list (or create new list)
(define-private (append-graduate-credential (graduate principal) (credential-id uint))
  (let (
    (existing (default-to { credential-ids: (list) }
                (map-get? graduate-credentials { graduate: graduate })))
  )
    (map-set graduate-credentials
      { graduate: graduate }
      { credential-ids: (unwrap-panic (as-max-len?
          (append (get credential-ids existing) credential-id)
          u20)) }
    )
  )
)

;; Append a credential-id to a university's issued list (or create new list)
(define-private (append-university-credential (university-id uint) (credential-id uint))
  (let (
    (existing (default-to { credential-ids: (list) }
                (map-get? university-credentials { university-id: university-id })))
  )
    (map-set university-credentials
      { university-id: university-id }
      { credential-ids: (unwrap-panic (as-max-len?
          (append (get credential-ids existing) credential-id)
          u500)) }
    )
  )
)

;; ------------------------------------------------------------
;; University management (contract owner only)
;; ------------------------------------------------------------

;; Register a new accredited university
(define-public (register-university
    (name          (string-ascii 128))
    (country       (string-ascii 64))
    (accreditation (string-ascii 64))
    (admin         principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (get-university-id-for-admin admin)) ERR-UNIVERSITY-EXISTS)
    (asserts! (> (len name) u0) ERR-INVALID-PARAMS)
    (let ((new-id (+ (var-get university-nonce) u1)))
      (var-set university-nonce new-id)
      (map-set universities
        { university-id: new-id }
        {
          name:          name,
          country:       country,
          accreditation: accreditation,
          admin:         admin,
          is-active:     true,
          registered-at: stacks-block-height,
          total-issued:  u0
        }
      )
      (map-set university-by-admin { admin: admin } { university-id: new-id })
      (ok new-id)
    )
  )
)

;; Deactivate or reactivate a university
(define-public (set-university-status (university-id uint) (active bool))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (let ((uni (unwrap! (map-get? universities { university-id: university-id })
                        ERR-UNIVERSITY-NOT-FOUND)))
      (map-set universities
        { university-id: university-id }
        (merge uni { is-active: active })
      )
      (ok true)
    )
  )
)

;; Transfer university admin rights to a new principal
(define-public (transfer-university-admin (university-id uint) (new-admin principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (let ((uni (unwrap! (map-get? universities { university-id: university-id })
                        ERR-UNIVERSITY-NOT-FOUND)))
      (map-delete university-by-admin { admin: (get admin uni) })
      (map-set university-by-admin { admin: new-admin } { university-id: university-id })
      (map-set universities
        { university-id: university-id }
        (merge uni { admin: new-admin })
      )
      (ok true)
    )
  )
)

;; ------------------------------------------------------------
;; Credential issuance (university admins only)
;; ------------------------------------------------------------

;; Issue a new credential (degree / certificate / diploma)
(define-public (issue-credential
    (graduate        principal)
    (credential-type uint)
    (degree-name     (string-ascii 128))
    (major           (string-ascii 128))
    (graduation-year uint)
    (honors          (string-ascii 64))
    (document-hash   (buff 32)))
  (let (
    (admin-entry   (unwrap! (get-university-id-for-admin tx-sender) ERR-NOT-AUTHORIZED))
    (university-id (get university-id admin-entry))
    (uni           (unwrap! (map-get? universities { university-id: university-id })
                            ERR-UNIVERSITY-NOT-FOUND))
  )
    (asserts! (get is-active uni) ERR-UNIVERSITY-INACTIVE)
    (asserts! (or (is-eq credential-type CREDENTIAL-TYPE-DEGREE)
                  (or (is-eq credential-type CREDENTIAL-TYPE-CERTIFICATE)
                      (is-eq credential-type CREDENTIAL-TYPE-DIPLOMA))) ERR-INVALID-PARAMS)
    (asserts! (> (len degree-name) u0) ERR-INVALID-PARAMS)
    (asserts! (> graduation-year u1900) ERR-INVALID-PARAMS)
    (let ((new-id (+ (var-get credential-nonce) u1)))
      (var-set credential-nonce new-id)
      (map-set credentials
        { credential-id: new-id }
        {
          university-id:   university-id,
          graduate:        graduate,
          credential-type: credential-type,
          degree-name:     degree-name,
          major:           major,
          graduation-year: graduation-year,
          honors:          honors,
          document-hash:   document-hash,
          issued-at:       stacks-block-height,
          status:          STATUS-ACTIVE,
          revocation-note: ""
        }
      )
      (append-graduate-credential graduate new-id)
      (append-university-credential university-id new-id)
      (map-set universities
        { university-id: university-id }
        (merge uni { total-issued: (+ (get total-issued uni) u1) })
      )
      (ok new-id)
    )
  )
)

;; Attach a transcript record to an existing credential
(define-public (attach-transcript
    (credential-id   uint)
    (gpa             (string-ascii 8))
    (credits         uint)
    (transcript-hash (buff 32)))
  (let (
    (admin-entry   (unwrap! (get-university-id-for-admin tx-sender) ERR-NOT-AUTHORIZED))
    (university-id (get university-id admin-entry))
    (cred          (unwrap! (map-get? credentials { credential-id: credential-id })
                            ERR-CREDENTIAL-NOT-FOUND))
  )
    (asserts! (is-eq (get university-id cred) university-id) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status cred) STATUS-ACTIVE) ERR-CREDENTIAL-REVOKED)
    (asserts! (> (len gpa) u0) ERR-INVALID-PARAMS)
    (map-set transcripts
      { credential-id: credential-id }
      {
        gpa:             gpa,
        credits:         credits,
        transcript-hash: transcript-hash,
        added-at:        stacks-block-height
      }
    )
    (ok true)
  )
)

;; Revoke a credential issued by the caller's university
(define-public (revoke-credential (credential-id uint) (note (string-ascii 256)))
  (let (
    (admin-entry   (unwrap! (get-university-id-for-admin tx-sender) ERR-NOT-AUTHORIZED))
    (university-id (get university-id admin-entry))
    (cred          (unwrap! (map-get? credentials { credential-id: credential-id })
                            ERR-CREDENTIAL-NOT-FOUND))
  )
    (asserts! (is-eq (get university-id cred) university-id) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq (get status cred) STATUS-REVOKED)) ERR-CREDENTIAL-REVOKED)
    (map-set credentials
      { credential-id: credential-id }
      (merge cred { status: STATUS-REVOKED, revocation-note: note })
    )
    (ok true)
  )
)

;; ------------------------------------------------------------
;; Verification (public - any employer or third party)
;; ------------------------------------------------------------

;; Verify a credential and record the check on-chain.
;; Returns the full credential snapshot so employers get everything in one call.
(define-public (verify-credential (credential-id uint) (note (string-ascii 256)))
  (let (
    (cred (unwrap! (map-get? credentials { credential-id: credential-id })
                   ERR-CREDENTIAL-NOT-FOUND))
  )
    (map-set verification-log
      { credential-id: credential-id, verifier: tx-sender }
      {
        verified-at: stacks-block-height,
        note:        note
      }
    )
    (ok {
      credential-id:   credential-id,
      university-id:   (get university-id cred),
      graduate:        (get graduate cred),
      credential-type: (get credential-type cred),
      degree-name:     (get degree-name cred),
      major:           (get major cred),
      graduation-year: (get graduation-year cred),
      honors:          (get honors cred),
      document-hash:   (get document-hash cred),
      issued-at:       (get issued-at cred),
      status:          (get status cred),
      is-valid:        (is-eq (get status cred) STATUS-ACTIVE)
    })
  )
)

;; ------------------------------------------------------------
;; Read-only queries
;; ------------------------------------------------------------

;; Get university details by ID
(define-read-only (get-university (university-id uint))
  (map-get? universities { university-id: university-id })
)

;; Get university details by admin principal
(define-read-only (get-university-by-admin (admin principal))
  (match (get-university-id-for-admin admin)
    entry (map-get? universities { university-id: (get university-id entry) })
    none
  )
)

;; Get full credential record
(define-read-only (get-credential (credential-id uint))
  (map-get? credentials { credential-id: credential-id })
)

;; Get transcript for a credential
(define-read-only (get-transcript (credential-id uint))
  (map-get? transcripts { credential-id: credential-id })
)

;; Get all credential IDs belonging to a graduate
(define-read-only (get-graduate-credential-ids (graduate principal))
  (default-to { credential-ids: (list) }
    (map-get? graduate-credentials { graduate: graduate }))
)

;; Get all credential IDs issued by a university
(define-read-only (get-university-credential-ids (university-id uint))
  (default-to { credential-ids: (list) }
    (map-get? university-credentials { university-id: university-id }))
)

;; Quick validity check - returns true only if credential exists and is active
(define-read-only (is-credential-valid (credential-id uint))
  (match (map-get? credentials { credential-id: credential-id })
    cred (is-eq (get status cred) STATUS-ACTIVE)
    false
  )
)

;; Get a specific verification log entry
(define-read-only (get-verification-log (credential-id uint) (verifier principal))
  (map-get? verification-log { credential-id: credential-id, verifier: verifier })
)

;; Get total credentials issued across the whole platform
(define-read-only (get-total-credentials)
  (var-get credential-nonce)
)

;; Get total registered universities
(define-read-only (get-total-universities)
  (var-get university-nonce)
)

;; Get a full bundle - credential + transcript + university info in one call
(define-read-only (get-credential-bundle (credential-id uint))
  (match (map-get? credentials { credential-id: credential-id })
    cred (some {
      credential:  cred,
      transcript:  (map-get? transcripts { credential-id: credential-id }),
      university:  (map-get? universities { university-id: (get university-id cred) })
    })
    none
  )
)
