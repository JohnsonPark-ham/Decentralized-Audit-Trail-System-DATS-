(define-constant ERR-NOT-AUTHORIZED u401)
(define-constant ERR-INVALID-DESCRIPTION u402)
(define-constant ERR-INVALID-DATA-HASH u403)
(define-constant ERR-INVALID-URI u404)
(define-constant ERR-LOG-NOT-FOUND u405)
(define-constant ERR-INVALID-LOG-ID u406)
(define-constant ERR-ACCESS-CONTROL-NOT-SET u407)
(define-constant ERR-INVALID-TIMESTAMP u408)
(define-constant ERR-MAX-LOGS-EXCEEDED u409)
(define-constant ERR-INVALID-CATEGORY u410)
(define-constant ERR-INVALID-METADATA u411)
(define-constant ERR-LOG-ALREADY-EXISTS u412)
(define-constant ERR-INVALID-HASH-FORMAT u413)
(define-constant ERR-INVALID-URI-LENGTH u414)
(define-constant ERR-INVALID-DESCRIPTION-LENGTH u415)
(define-constant ERR-INVALID-CATEGORY-LENGTH u416)
(define-constant ERR-INVALID-METADATA-LENGTH u417)
(define-constant ERR-AUTHORITY-NOT-VERIFIED u418)
(define-constant ERR-INVALID-UPDATE-PARAM u419)
(define-constant ERR-UPDATE-NOT-ALLOWED u420)

(define-data-var log-count uint u0)
(define-data-var max-logs uint u1000000)
(define-data-var access-control-contract (optional principal) none)
(define-data-var authority-contract (optional principal) none)

(define-map logs
  uint
  {
    timestamp: uint,
    description: (string-ascii 256),
    data-hash: (string-ascii 64),
    uri: (string-ascii 256),
    creator: principal,
    category: (string-ascii 50),
    metadata: (string-ascii 512)
  }
)

(define-map logs-by-creator
  principal
  (list 1000 uint)
)

(define-map logs-by-category
  (string-ascii 50)
  (list 1000 uint)
)

(define-private (validate-description (desc (string-ascii 256)))
  (if (and (> (len desc) u0) (<= (len desc) u256))
      (ok true)
      (err ERR-INVALID-DESCRIPTION-LENGTH))
)

(define-private (validate-data-hash (hash (string-ascii 64)))
  (if (is-eq (len hash) u64)
      (ok true)
      (err ERR-INVALID-HASH-FORMAT))
)

(define-private (validate-uri (uri (string-ascii 256)))
  (if (<= (len uri) u256)
      (ok true)
      (err ERR-INVALID-URI-LENGTH))
)

(define-private (validate-category (cat (string-ascii 50)))
  (if (<= (len cat) u50)
      (ok true)
      (err ERR-INVALID-CATEGORY-LENGTH))
)

(define-private (validate-metadata (meta (string-ascii 512)))
  (if (<= (len meta) u512)
      (ok true)
      (err ERR-INVALID-METADATA-LENGTH))
)

(define-private (validate-log-id (id uint))
  (if (> id u0)
      (ok true)
      (err ERR-INVALID-LOG-ID))
)

(define-private (validate-timestamp (ts uint))
  (if (>= ts block-height)
      (ok true)
      (err ERR-INVALID-TIMESTAMP))
)

(define-private (has-role (role (string-ascii 32)))
  (let ((ac (unwrap! (var-get access-control-contract) (err ERR-ACCESS-CONTROL-NOT-SET))))
    (contract-call? ac has-role role tx-sender)
  )
)

(define-read-only (get-log (id uint))
  (map-get? logs id)
)

(define-read-only (get-logs-by-creator (creator principal))
  (default-to (list) (map-get? logs-by-creator creator))
)

(define-read-only (get-logs-by-category (category (string-ascii 50)))
  (default-to (list) (map-get? logs-by-category category))
)

(define-read-only (get-log-count)
  (ok (var-get log-count))
)

(define-public (set-access-control-contract (contract-principal principal))
  (begin
    (asserts! (is-eq tx-sender contract-caller) (err ERR-NOT-AUTHORIZED))
    (asserts! (is-none (var-get access-control-contract)) (err ERR-ACCESS-CONTROL-NOT-SET))
    (var-set access-control-contract (some contract-principal))
    (ok true)
  )
)

(define-public (set-authority-contract (contract-principal principal))
  (begin
    (asserts! (is-eq tx-sender contract-caller) (err ERR-NOT-AUTHORIZED))
    (asserts! (is-none (var-get authority-contract)) (err ERR-AUTHORITY-NOT-VERIFIED))
    (var-set authority-contract (some contract-principal))
    (ok true)
  )
)

(define-public (set-max-logs (new-max uint))
  (begin
    (asserts! (unwrap-panic (has-role "admin")) (err ERR-NOT-AUTHORIZED))
    (asserts! (> new-max u0) (err ERR-INVALID-UPDATE-PARAM))
    (var-set max-logs new-max)
    (ok true)
  )
)

(define-public (create-log
  (description (string-ascii 256))
  (data-hash (string-ascii 64))
  (uri (string-ascii 256))
  (category (string-ascii 50))
  (metadata (string-ascii 512))
)
  (let (
        (next-id (+ (var-get log-count) u1))
        (current-max (var-get max-logs))
        (creator tx-sender)
      )
    (asserts! (< (var-get log-count) current-max) (err ERR-MAX-LOGS-EXCEEDED))
    (try! (validate-description description))
    (try! (validate-data-hash data-hash))
    (try! (validate-uri uri))
    (try! (validate-category category))
    (try! (validate-metadata metadata))
    (asserts! (unwrap-panic (has-role "logger")) (err ERR-NOT-AUTHORIZED))
    (map-set logs next-id
      {
        timestamp: block-height,
        description: description,
        data-hash: data-hash,
        uri: uri,
        creator: creator,
        category: category,
        metadata: metadata
      }
    )
    (map-set logs-by-creator creator
      (unwrap! (as-max-len? (append (get-logs-by-creator creator) next-id) u1000) (err ERR-INVALID-UPDATE-PARAM))
    )
    (map-set logs-by-category category
      (unwrap! (as-max-len? (append (get-logs-by-category category) next-id) u1000) (err ERR-INVALID-UPDATE-PARAM))
    )
    (var-set log-count next-id)
    (print { event: "LogCreated", id: next-id, creator: creator })
    (ok next-id)
  )
)

(define-public (update-log-metadata
  (log-id uint)
  (new-metadata (string-ascii 512))
)
  (let ((log (map-get? logs log-id)))
    (match log
      l
        (begin
          (asserts! (is-eq (get creator l) tx-sender) (err ERR-NOT-AUTHORIZED))
          (try! (validate-metadata new-metadata))
          (map-set logs log-id
            (merge l { metadata: new-metadata })
          )
          (print { event: "LogUpdated", id: log-id })
          (ok true)
        )
      (err ERR-LOG-NOT-FOUND)
    )
  )
)