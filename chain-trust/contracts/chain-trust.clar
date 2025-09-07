;; Secure Chain Messenger Contract
;; A decentralized messaging system with encryption and access controls

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_MESSAGE_NOT_FOUND (err u101))
(define-constant ERR_INVALID_RECIPIENT (err u102))
(define-constant ERR_MESSAGE_ALREADY_READ (err u103))
(define-constant ERR_INVALID_KEY (err u104))
(define-constant MAX_MESSAGE_LENGTH u1000)

;; Data Variables
(define-data-var next-message-id uint u1)
(define-data-var contract-active bool true)

;; Data Maps
;; Store encrypted messages
(define-map Messages
    { message-id: uint }
    {
        sender: principal,
        recipient: principal,
        encrypted-content: (string-utf8 1000),
        timestamp: uint,
        is-read: bool,
        message-hash: (buff 32)
    }
)

;; Store user public keys for encryption
(define-map UserKeys
    { user: principal }
    {
        public-key: (buff 33),
        key-timestamp: uint,
        is-active: bool
    }
)

;; Store message access permissions
(define-map MessageAccess
    { message-id: uint, user: principal }
    { can-read: bool, access-granted-at: uint }
)

;; User message counts for pagination
(define-map UserMessageCounts
    { user: principal }
    { sent-count: uint, received-count: uint }
)

;; Read-only functions

;; Get message details (only sender or recipient can view)
(define-read-only (get-message (message-id uint))
    (let ((message-data (map-get? Messages { message-id: message-id })))
        (match message-data
            message (if (or (is-eq tx-sender (get sender message))
                           (is-eq tx-sender (get recipient message)))
                       (ok message)
                       ERR_UNAUTHORIZED)
            ERR_MESSAGE_NOT_FOUND
        )
    )
)

;; Get user's public key
(define-read-only (get-user-key (user principal))
    (map-get? UserKeys { user: user })
)

;; Get user message counts
(define-read-only (get-user-message-count (user principal))
    (default-to { sent-count: u0, received-count: u0 }
                (map-get? UserMessageCounts { user: user }))
)

;; Check if user can read a specific message
(define-read-only (can-read-message (message-id uint) (user principal))
    (let ((message-data (map-get? Messages { message-id: message-id })))
        (match message-data
            message (or (is-eq user (get sender message))
                       (is-eq user (get recipient message))
                       (default-to false 
                          (get can-read 
                               (map-get? MessageAccess 
                                        { message-id: message-id, user: user }))))
            false
        )
    )
)

;; Get contract status
(define-read-only (get-contract-status)
    {
        active: (var-get contract-active),
        next-message-id: (var-get next-message-id),
        owner: CONTRACT_OWNER
    }
)

;; Public functions

;; Register or update user's public key
(define-public (register-public-key (public-key (buff 33)))
    (let ((current-block stacks-block-height))
        (if (var-get contract-active)
            (begin
                (map-set UserKeys
                    { user: tx-sender }
                    {
                        public-key: public-key,
                        key-timestamp: current-block,
                        is-active: true
                    }
                )
                (ok true)
            )
            ERR_UNAUTHORIZED
        )
    )
)

;; Send encrypted message
(define-public (send-message 
                (recipient principal) 
                (encrypted-content (string-utf8 1000))
                (message-hash (buff 32)))
    (let ((message-id (var-get next-message-id))
          (current-block stacks-block-height)
          (recipient-key (map-get? UserKeys { user: recipient })))
        
        ;; Check if contract is active and recipient has registered key
        (asserts! (var-get contract-active) ERR_UNAUTHORIZED)
        (asserts! (is-some recipient-key) ERR_INVALID_RECIPIENT)
        (asserts! (<= (len encrypted-content) MAX_MESSAGE_LENGTH) ERR_INVALID_KEY)
        
        ;; Store the message
        (map-set Messages
            { message-id: message-id }
            {
                sender: tx-sender,
                recipient: recipient,
                encrypted-content: encrypted-content,
                timestamp: current-block,
                is-read: false,
                message-hash: message-hash
            }
        )
        
        ;; Update message counts
        (let ((sender-counts (get-user-message-count tx-sender))
              (recipient-counts (get-user-message-count recipient)))
            (map-set UserMessageCounts
                { user: tx-sender }
                {
                    sent-count: (+ (get sent-count sender-counts) u1),
                    received-count: (get received-count sender-counts)
                }
            )
            (map-set UserMessageCounts
                { user: recipient }
                {
                    sent-count: (get sent-count recipient-counts),
                    received-count: (+ (get received-count recipient-counts) u1)
                }
            )
        )
        
        ;; Increment next message ID
        (var-set next-message-id (+ message-id u1))
        
        (ok message-id)
    )
)

;; Mark message as read (only recipient can do this)
(define-public (mark-message-read (message-id uint))
    (let ((message-data (map-get? Messages { message-id: message-id })))
        (match message-data
            message (if (is-eq tx-sender (get recipient message))
                       (begin
                           (map-set Messages
                               { message-id: message-id }
                               (merge message { is-read: true })
                           )
                           (ok true)
                       )
                       ERR_UNAUTHORIZED)
            ERR_MESSAGE_NOT_FOUND
        )
    )
)

;; Grant read access to a third party (only sender can do this)
(define-public (grant-message-access (message-id uint) (user principal))
    (let ((message-data (map-get? Messages { message-id: message-id })))
        (match message-data
            message (if (is-eq tx-sender (get sender message))
                       (begin
                           (map-set MessageAccess
                               { message-id: message-id, user: user }
                               { 
                                   can-read: true, 
                                   access-granted-at: stacks-block-height
                               }
                           )
                           (ok true)
                       )
                       ERR_UNAUTHORIZED)
            ERR_MESSAGE_NOT_FOUND
        )
    )
)

;; Revoke read access from a third party (only sender can do this)
(define-public (revoke-message-access (message-id uint) (user principal))
    (let ((message-data (map-get? Messages { message-id: message-id })))
        (match message-data
            message (if (is-eq tx-sender (get sender message))
                       (begin
                           (map-delete MessageAccess
                               { message-id: message-id, user: user }
                           )
                           (ok true)
                       )
                       ERR_UNAUTHORIZED)
            ERR_MESSAGE_NOT_FOUND
        )
    )
)

;; Deactivate user's key (user can deactivate their own key)
(define-public (deactivate-key)
    (let ((user-key (map-get? UserKeys { user: tx-sender })))
        (match user-key
            key-data (begin
                         (map-set UserKeys
                             { user: tx-sender }
                             (merge key-data { is-active: false })
                         )
                         (ok true)
                     )
            ERR_INVALID_KEY
        )
    )
)

;; Admin functions (only contract owner)

;; Toggle contract active status
(define-public (toggle-contract-status)
    (if (is-eq tx-sender CONTRACT_OWNER)
        (begin
            (var-set contract-active (not (var-get contract-active)))
            (ok (var-get contract-active))
        )
        ERR_UNAUTHORIZED
    )
)

;; Emergency function to deactivate any user's key (only owner)
(define-public (admin-deactivate-key (user principal))
    (if (is-eq tx-sender CONTRACT_OWNER)
        (let ((user-key (map-get? UserKeys { user: user })))
            (match user-key
                key-data (begin
                             (map-set UserKeys
                                 { user: user }
                                 (merge key-data { is-active: false })
                             )
                             (ok true)
                         )
                ERR_INVALID_KEY
            )
        )
        ERR_UNAUTHORIZED
    )
)