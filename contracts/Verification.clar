(define-constant ERR-NOT-FOUND u1000)
(define-constant ERR-HASH-MISMATCH u1001)
(define-constant ERR-CHAIN-BROKEN u1002)
(define-constant ERR-INVALID-ENTRY u1003)
(define-constant ERR-UNAUTHORIZED u1004)

(define-constant CONTRACT-OWNER tx-sender)

(define-data-var log-nonce uint u0)

(define-map logs
  uint
  {
    timestamp: uint,
    creator: principal,
    description: (string-ascii 256),
    data-hash: (buff 32),
    prev-hash: (buff 32),
    metadata-uri: (optional (string-ascii 256))
  }
)

(define-map hash-to-id (buff 32) uint)

(define-read-only (get-log (id uint))
  (map-get? logs id)
)

(define-read-only (get-log-id-by-hash (data-hash (buff 32)))
  (map-get? hash-to-id data-hash)
)

(define-read-only (hash-entry (description (string-ascii 256))
                               (data-hash (buff 32))
                               (prev-hash (buff 32))
                               (metadata-uri (optional (string-ascii 256))))
  (sha256 (concat (concat (concat description data-hash) prev-hash)
                  (default-to 0x metadata-uri)))
)

(define-public (create-log (description (string-ascii 256))
                           (data-hash (buff 32))
                           (metadata-uri (optional (string-ascii 256))))
  (let ((id (+ (var-get log-nonce) u1))
        (prev-entry (map-get? logs (var-get log-nonce)))
        (prev-hash (if (is-none prev-entry)
                       0x0000000000000000000000000000000000000000000000000000000000000000
                       (get data-hash (unwrap! prev-entry ERR-INVALID-ENTRY))))
        (entry-hash (hash-entry description data-hash prev-hash metadata-uri)))
    (asserts! (is-eq (len data-hash) u32) (err ERR-INVALID-ENTRY))
    (map-set logs id
      {
        timestamp: block-height,
        creator: tx-sender,
        description: description,
        data-hash: data-hash,
        prev-hash: prev-hash,
        metadata-uri: metadata-uri
      })
    (map-set hash-to-id entry-hash id)
    (var-set log-nonce id)
    (print {event: "log-created", id: id, entry-hash: entry-hash})
    (ok id))
)

(define-read-only (verify-single (id uint) (expected-data-hash (buff 32)))
  (match (map-get? logs id)
    entry (if (and (is-eq (get data-hash entry) expected-data-hash)
                   (is-eq (hash-entry (get description entry)
                                      (get data-hash entry)
                                      (get prev-hash entry)
                                      (get metadata-uri entry))
                          expected-data-hash))
              (ok true)
              (err ERR-HASH-MISMATCH))
    (err ERR-NOT-FOUND))
)

(define-read-only (verify-chain-from (start-id uint) (end-id uint))
  (let ((current-id start-id)
        (expected-prev 0x0000000000000000000000000000000000000000000000000000000000000000))
    (fold check-chain-iter
          (range-inclusive start-id end-id)
          {current: current-id, prev-hash: expected-prev, valid: true})))

(define-private (check-chain-iter (id uint)
                                  (state {current: uint, prev-hash: (buff 32), valid: bool}))
  (if (not (get valid state))
      state
      (match (map-get? logs id)
        entry (let ((actual-prev (get prev-hash entry)))
                (if (is-eq actual-prev (get prev-hash state))
                    {current: (+ id u1),
                     prev-hash: (get data-hash entry),
                     valid: true}
                    {current: id,
                     prev-hash: (get prev-hash state),
                     valid: false}))
        {current: id,
         prev-hash: (get prev-hash state),
         valid: false})))

(define-read-only (verify-chain-integrity (latest-id uint))
  (let ((result (fold check-chain-iter
                      (range-inclusive u1 latest-id)
                      {current: u1,
                       prev-hash: 0x0000000000000000000000000000000000000000000000000000000000000000,
                       valid: true})))
    (if (and (get valid result) (is-eq (get current result) (+ latest-id u1)))
        (ok true)
        (err (if (not (get valid result)) ERR-CHAIN-BROKEN ERR-NOT-FOUND))))
)

(define-read-only (get-merkle-proof (target-id uint))
  (let ((proof (list)))
    (fold build-proof
          (range-inclusive u1 (var-get log-nonce))
          {id: target-id, proof: proof, found: false})))

(define-private (build-proof (id uint)
                             (state {id: uint, proof: (list 20 (buff 32)), found: bool}))
  (if (get found state)
      state
      (match (map-get? logs id)
        entry (if (is-eq id (get id state))
                  {id: id,
                   proof: (unwrap! (as-max-len? (append (get proof state)
                                              (get data-hash entry)) u20) (list)),
                   found: true}
                  {id: (get id state),
                   proof: (unwrap! (as-max-len? (append (get proof state)
                                              (get data-hash entry)) u20) (list)),
                   found: false})
        state)))