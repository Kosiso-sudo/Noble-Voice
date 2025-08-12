;; Anonymous Whistleblower Protection Platform Smart Contract
;; A decentralized platform for secure, anonymous reporting of misconduct
;; with cryptographic identity protection, community verification, and financial incentives

;; ERROR CONSTANTS

(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-INVALID-REPORT-DATA (err u101))
(define-constant ERR-REPORT-NOT-FOUND (err u102))
(define-constant ERR-ALREADY-VERIFIED (err u103))
(define-constant ERR-INSUFFICIENT-VERIFICATION-STAKE (err u104))
(define-constant ERR-DUPLICATE-VOTE-ATTEMPT (err u105))
(define-constant ERR-VOTING-DEADLINE-EXPIRED (err u106))
(define-constant ERR-REPORT-NOT-VERIFIED (err u107))
(define-constant ERR-REWARD-ALREADY-DISTRIBUTED (err u108))
(define-constant ERR-INVALID-EVIDENCE-HASH (err u109))
(define-constant ERR-CASE-ALREADY-CLOSED (err u110))
(define-constant ERR-INVALID-TRANSFER-AMOUNT (err u111))
(define-constant ERR-INVALID-PRINCIPAL-ADDRESS (err u112))

;; PLATFORM CONFIGURATION

(define-constant contract-deployer tx-sender)
(define-constant minimum-verifier-stake u1000000) ;; 1 STX minimum stake requirement
(define-constant community-voting-window u144) ;; ~24 hours in blocks
(define-constant minimum-verification-consensus u3) ;; Votes needed for verification
(define-constant whistleblower-reward-percentage u10) ;; 10% of recovered funds
(define-constant maximum-funding-per-transaction u1000000000) ;; Max funding limit

;; Platform status tracking
(define-data-var next-available-report-id uint u1)
(define-data-var platform-treasury-balance uint u0)
(define-data-var total-submitted-reports uint u0)
(define-data-var total-community-verified-reports uint u0)

;; REPORT STATUS AND SEVERITY DEFINITIONS

;; Report lifecycle status indicators
(define-constant report-status-submitted u0)
(define-constant report-status-under-community-review u1)
(define-constant report-status-community-verified u2)
(define-constant report-status-community-rejected u3)
(define-constant report-status-investigation-closed u4)

;; Misconduct severity classification
(define-constant severity-level-minor u1)
(define-constant severity-level-moderate u2)
(define-constant severity-level-serious u3)
(define-constant severity-level-critical u4)

;; CORE DATA STRUCTURES

;; Primary whistleblower report registry
(define-map whistleblower-reports
  uint
  {
    original-reporter: principal,
    cryptographic-identity-hash: (buff 64),
    accused-entity-name: (string-ascii 100),
    misconduct-category: (string-ascii 50),
    severity-classification: uint,
    primary-evidence-hash: (buff 64),
    detailed-description-hash: (buff 64),
    current-status: uint,
    submission-timestamp: uint,
    community-verification-votes: uint,
    community-rejection-votes: uint,
    voting-deadline-block: uint,
    calculated-reward-amount: uint,
    reward-distribution-completed: bool,
    total-recovered-funds: uint
  })

;; Supporting evidence documentation
(define-map additional-evidence-storage
  uint
  {
    total-evidence-pieces: uint,
    evidence-hash-collection: (list 10 (buff 64)),
    last-evidence-update: uint
  })

;; Community verifier registry
(define-map community-verifier-profiles
  principal
  {
    staked-verification-amount: uint,
    community-reputation-score: uint,
    total-verification-votes: uint,
    successful-verification-count: uint,
    active-verifier-status: bool,
    verifier-registration-block: uint
  })

;; Community voting record
(define-map community-verification-votes
  {verifier-address: principal, target-report-id: uint}
  {
    verification-decision: bool, ;; true = verify, false = reject
    stake-weight-used: uint,
    vote-submission-timestamp: uint
  })

;; Anonymous reporter activity tracking
(define-map anonymous-reporter-statistics
  (buff 64)
  {
    total-reports-submitted: uint,
    cumulative-rewards-earned: uint,
    most-recent-report-block: uint
  })

;; Investigation case management
(define-map active-investigation-cases
  uint
  {
    assigned-case-investigator: principal,
    current-investigation-phase: (string-ascii 50),
    last-status-update-block: uint,
    investigation-notes-hash: (buff 64)
  })

;; ACCESS CONTROL REGISTRIES

(define-map authorized-case-investigators principal bool)
(define-map authorized-platform-administrators principal bool)

;; Initialize contract with deployer permissions
(begin
  (map-set authorized-platform-administrators contract-deployer true)
  (map-set authorized-case-investigators contract-deployer true)
)

;; READ-ONLY QUERY FUNCTIONS

(define-read-only (get-whistleblower-report-details (report-identifier uint))
  (map-get? whistleblower-reports report-identifier))

(define-read-only (get-report-evidence-collection (report-identifier uint))
  (map-get? additional-evidence-storage report-identifier))

(define-read-only (get-community-verifier-profile (verifier-address principal))
  (map-get? community-verifier-profiles verifier-address))

(define-read-only (get-verifier-vote-record (verifier-address principal) (report-identifier uint))
  (map-get? community-verification-votes {verifier-address: verifier-address, target-report-id: report-identifier}))

(define-read-only (get-anonymous-reporter-activity (anonymous-identity-hash (buff 64)))
  (map-get? anonymous-reporter-statistics anonymous-identity-hash))

(define-read-only (get-investigation-case-details (report-identifier uint))
  (map-get? active-investigation-cases report-identifier))

(define-read-only (get-platform-statistics)
  {
    total-reports: (var-get total-submitted-reports),
    verified-reports: (var-get total-community-verified-reports),
    treasury-balance: (var-get platform-treasury-balance),
    next-report-id: (var-get next-available-report-id)
  })

(define-read-only (check-investigator-authorization (user-address principal))
  (default-to false (map-get? authorized-case-investigators user-address)))

(define-read-only (check-administrator-authorization (user-address principal))
  (default-to false (map-get? authorized-platform-administrators user-address)))

(define-read-only (calculate-whistleblower-reward (recovered-funds-amount uint))
  (/ (* recovered-funds-amount whistleblower-reward-percentage) u100))

(define-read-only (get-verifier-voting-power (verifier-address principal))
  (let ((verifier-profile (map-get? community-verifier-profiles verifier-address)))
    (match verifier-profile
      profile (get staked-verification-amount profile)
      u0)))

;; PRIVATE UTILITY FUNCTIONS

(define-private (generate-cryptographic-anonymous-identity (reporter-address principal) (unique-nonce uint))
  (let ((reporter-buffer (unwrap-panic (to-consensus-buff? reporter-address)))
        (nonce-buffer (unwrap-panic (to-consensus-buff? unique-nonce)))
        (block-height-buffer (unwrap-panic (to-consensus-buff? block-height))))
    (sha512 (concat (concat reporter-buffer nonce-buffer) block-height-buffer))))

(define-private (update-verifier-community-reputation (verifier-address principal) (verification-successful bool))
  (let ((current-profile (default-to 
    {staked-verification-amount: u0, community-reputation-score: u0, total-verification-votes: u0, 
     successful-verification-count: u0, active-verifier-status: false, verifier-registration-block: u0}
    (map-get? community-verifier-profiles verifier-address))))
    (map-set community-verifier-profiles verifier-address
      (merge current-profile {
        total-verification-votes: (+ (get total-verification-votes current-profile) u1),
        successful-verification-count: (if verification-successful 
          (+ (get successful-verification-count current-profile) u1)
          (get successful-verification-count current-profile)),
        community-reputation-score: (if verification-successful
          (+ (get community-reputation-score current-profile) u10)
          (if (> (get community-reputation-score current-profile) u5)
            (- (get community-reputation-score current-profile) u5)
            u0))
      }))))

(define-private (validate-evidence-hash-integrity (evidence-hash (buff 64)))
  (> (len evidence-hash) u0))

(define-private (validate-report-submission-data (entity-name (string-ascii 100)) 
                                                (category (string-ascii 50))
                                                (severity uint))
  (and 
    (> (len entity-name) u0)
    (> (len category) u0)
    (>= severity severity-level-minor)
    (<= severity severity-level-critical)))

(define-private (validate-principal-address (address-to-validate principal))
  (not (is-eq address-to-validate 'ST000000000000000000002AMW42H)))

(define-private (validate-transaction-amount (amount uint))
  (and (> amount u0) (<= amount maximum-funding-per-transaction)))

(define-private (validate-report-identifier (report-id uint))
  (and (> report-id u0) (< report-id (var-get next-available-report-id))))

;; CORE PLATFORM FUNCTIONS

;; Submit new whistleblower report with optional anonymity
(define-public (submit-whistleblower-report 
  (accused-entity (string-ascii 100))
  (misconduct-category (string-ascii 50))
  (severity-level uint)
  (primary-evidence-hash (buff 64))
  (description-hash (buff 64))
  (request-anonymous-protection bool))
  (let ((current-report-id (var-get next-available-report-id))
        (reporter-identity-hash (if request-anonymous-protection 
          (generate-cryptographic-anonymous-identity tx-sender current-report-id)
          (sha512 (unwrap-panic (to-consensus-buff? tx-sender))))))
    (asserts! (validate-report-submission-data accused-entity misconduct-category severity-level) ERR-INVALID-REPORT-DATA)
    (asserts! (validate-evidence-hash-integrity primary-evidence-hash) ERR-INVALID-EVIDENCE-HASH)
    (asserts! (validate-evidence-hash-integrity description-hash) ERR-INVALID-EVIDENCE-HASH)
    
    ;; Register the whistleblower report
    (map-set whistleblower-reports current-report-id {
      original-reporter: tx-sender,
      cryptographic-identity-hash: reporter-identity-hash,
      accused-entity-name: accused-entity,
      misconduct-category: misconduct-category,
      severity-classification: severity-level,
      primary-evidence-hash: primary-evidence-hash,
      detailed-description-hash: description-hash,
      current-status: report-status-submitted,
      submission-timestamp: block-height,
      community-verification-votes: u0,
      community-rejection-votes: u0,
      voting-deadline-block: (+ block-height community-voting-window),
      calculated-reward-amount: u0,
      reward-distribution-completed: false,
      total-recovered-funds: u0
    })
    
    ;; Initialize evidence storage
    (map-set additional-evidence-storage current-report-id {
      total-evidence-pieces: u1,
      evidence-hash-collection: (list primary-evidence-hash),
      last-evidence-update: block-height
    })
    
    ;; Update anonymous reporter tracking if applicable
    (if request-anonymous-protection
      (let ((current-statistics (default-to 
        {total-reports-submitted: u0, cumulative-rewards-earned: u0, most-recent-report-block: u0}
        (map-get? anonymous-reporter-statistics reporter-identity-hash))))
        (map-set anonymous-reporter-statistics reporter-identity-hash
          (merge current-statistics {
            total-reports-submitted: (+ (get total-reports-submitted current-statistics) u1),
            most-recent-report-block: block-height
          })))
      true)
    
    ;; Update platform metrics
    (var-set next-available-report-id (+ current-report-id u1))
    (var-set total-submitted-reports (+ (var-get total-submitted-reports) u1))
    
    (ok current-report-id)))

;; Append additional evidence to existing report
(define-public (append-supporting-evidence (report-identifier uint) (additional-evidence-hash (buff 64)))
  (let ((target-report (unwrap! (map-get? whistleblower-reports report-identifier) ERR-REPORT-NOT-FOUND))
        (current-evidence (unwrap! (map-get? additional-evidence-storage report-identifier) ERR-REPORT-NOT-FOUND)))
    (asserts! (validate-report-identifier report-identifier) ERR-INVALID-REPORT-DATA)
    (asserts! (is-eq (get original-reporter target-report) tx-sender) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (not (is-eq (get current-status target-report) report-status-investigation-closed)) ERR-CASE-ALREADY-CLOSED)
    (asserts! (validate-evidence-hash-integrity additional-evidence-hash) ERR-INVALID-EVIDENCE-HASH)
    (asserts! (< (get total-evidence-pieces current-evidence) u10) ERR-INVALID-EVIDENCE-HASH)
    
    (map-set additional-evidence-storage report-identifier {
      total-evidence-pieces: (+ (get total-evidence-pieces current-evidence) u1),
      evidence-hash-collection: (unwrap-panic (as-max-len? 
        (append (get evidence-hash-collection current-evidence) additional-evidence-hash) u10)),
      last-evidence-update: block-height
    })
    
    (ok true)))

;; Register as community verifier with stake
(define-public (register-as-community-verifier)
  (let ((user-stx-balance (stx-get-balance tx-sender)))
    (asserts! (>= user-stx-balance minimum-verifier-stake) ERR-INSUFFICIENT-VERIFICATION-STAKE)
    
    (try! (stx-transfer? minimum-verifier-stake tx-sender (as-contract tx-sender)))
    
    (map-set community-verifier-profiles tx-sender {
      staked-verification-amount: minimum-verifier-stake,
      community-reputation-score: u100,
      total-verification-votes: u0,
      successful-verification-count: u0,
      active-verifier-status: true,
      verifier-registration-block: block-height
    })
    
    (var-set platform-treasury-balance (+ (var-get platform-treasury-balance) minimum-verifier-stake))
    (ok true)))

;; Submit community verification vote
(define-public (submit-community-verification-vote (report-identifier uint) (verification-decision bool))
  (let ((target-report (unwrap! (map-get? whistleblower-reports report-identifier) ERR-REPORT-NOT-FOUND))
        (verifier-profile (unwrap! (map-get? community-verifier-profiles tx-sender) ERR-UNAUTHORIZED-ACCESS))
        (verifier-voting-power (get staked-verification-amount verifier-profile)))
    (asserts! (validate-report-identifier report-identifier) ERR-INVALID-REPORT-DATA)
    (asserts! (get active-verifier-status verifier-profile) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (<= block-height (get voting-deadline-block target-report)) ERR-VOTING-DEADLINE-EXPIRED)
    (asserts! (is-none (map-get? community-verification-votes 
      {verifier-address: tx-sender, target-report-id: report-identifier})) ERR-DUPLICATE-VOTE-ATTEMPT)
    (asserts! (not (is-eq (get current-status target-report) report-status-community-verified)) ERR-ALREADY-VERIFIED)
    
    ;; Record community vote
    (map-set community-verification-votes {verifier-address: tx-sender, target-report-id: report-identifier} {
      verification-decision: verification-decision,
      stake-weight-used: verifier-voting-power,
      vote-submission-timestamp: block-height
    })
    
    ;; Update report vote tallies
    (map-set whistleblower-reports report-identifier
      (merge target-report {
        community-verification-votes: (if verification-decision 
          (+ (get community-verification-votes target-report) u1)
          (get community-verification-votes target-report)),
        community-rejection-votes: (if verification-decision
          (get community-rejection-votes target-report)
          (+ (get community-rejection-votes target-report) u1)),
        current-status: report-status-under-community-review
      }))
    
    ;; Check for consensus and update status
    (let ((updated-report (unwrap-panic (map-get? whistleblower-reports report-identifier))))
      (if (>= (get community-verification-votes updated-report) minimum-verification-consensus)
        (begin
          (map-set whistleblower-reports report-identifier
            (merge updated-report {current-status: report-status-community-verified}))
          (var-set total-community-verified-reports (+ (var-get total-community-verified-reports) u1))
          (update-verifier-community-reputation tx-sender true))
        (if (>= (get community-rejection-votes updated-report) minimum-verification-consensus)
          (begin
            (map-set whistleblower-reports report-identifier
              (merge updated-report {current-status: report-status-community-rejected}))
            (update-verifier-community-reputation tx-sender false))
          true)))
    
    (ok true)))

;; INVESTIGATION MANAGEMENT FUNCTIONS

;; Assign verified case to authorized investigator
(define-public (assign-investigation-case (report-identifier uint) (designated-investigator principal))
  (let ((target-report (unwrap! (map-get? whistleblower-reports report-identifier) ERR-REPORT-NOT-FOUND)))
    (asserts! (validate-report-identifier report-identifier) ERR-INVALID-REPORT-DATA)
    (asserts! (validate-principal-address designated-investigator) ERR-INVALID-PRINCIPAL-ADDRESS)
    (asserts! (check-administrator-authorization tx-sender) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (check-investigator-authorization designated-investigator) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-eq (get current-status target-report) report-status-community-verified) ERR-REPORT-NOT-VERIFIED)
    
    (map-set active-investigation-cases report-identifier {
      assigned-case-investigator: designated-investigator,
      current-investigation-phase: "case-assigned-pending-review",
      last-status-update-block: block-height,
      investigation-notes-hash: 0x00
    })
    
    (ok true)))

;; Update ongoing investigation status
(define-public (update-investigation-progress 
  (report-identifier uint) 
  (investigation-phase (string-ascii 50))
  (updated-notes-hash (buff 64)))
  (let ((case-details (unwrap! (map-get? active-investigation-cases report-identifier) ERR-REPORT-NOT-FOUND)))
    (asserts! (validate-report-identifier report-identifier) ERR-INVALID-REPORT-DATA)
    (asserts! (> (len investigation-phase) u0) ERR-INVALID-REPORT-DATA)
    (asserts! (validate-evidence-hash-integrity updated-notes-hash) ERR-INVALID-EVIDENCE-HASH)
    (asserts! (or (is-eq (get assigned-case-investigator case-details) tx-sender)
                  (check-administrator-authorization tx-sender)) ERR-UNAUTHORIZED-ACCESS)
    
    (map-set active-investigation-cases report-identifier
      (merge case-details {
        current-investigation-phase: investigation-phase,
        last-status-update-block: block-height,
        investigation-notes-hash: updated-notes-hash
      }))
    
    (ok true)))

;; REWARD DISTRIBUTION FUNCTIONS

;; Set whistleblower reward based on recovered funds
(define-public (establish-whistleblower-reward (report-identifier uint) (total-recovered-amount uint))
  (let ((target-report (unwrap! (map-get? whistleblower-reports report-identifier) ERR-REPORT-NOT-FOUND)))
    (asserts! (validate-report-identifier report-identifier) ERR-INVALID-REPORT-DATA)
    (asserts! (validate-transaction-amount total-recovered-amount) ERR-INVALID-TRANSFER-AMOUNT)
    (asserts! (check-administrator-authorization tx-sender) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-eq (get current-status target-report) report-status-community-verified) ERR-REPORT-NOT-VERIFIED)
    
    (let ((calculated-reward (calculate-whistleblower-reward total-recovered-amount)))
      (map-set whistleblower-reports report-identifier
        (merge target-report {
          calculated-reward-amount: calculated-reward,
          total-recovered-funds: total-recovered-amount
        })))
    
    (ok true)))

;; Distribute reward to verified whistleblower
(define-public (distribute-whistleblower-reward (report-identifier uint))
  (let ((target-report (unwrap! (map-get? whistleblower-reports report-identifier) ERR-REPORT-NOT-FOUND)))
    (asserts! (validate-report-identifier report-identifier) ERR-INVALID-REPORT-DATA)
    (asserts! (is-eq (get original-reporter target-report) tx-sender) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-eq (get current-status target-report) report-status-community-verified) ERR-REPORT-NOT-VERIFIED)
    (asserts! (> (get calculated-reward-amount target-report) u0) ERR-INVALID-REPORT-DATA)
    (asserts! (not (get reward-distribution-completed target-report)) ERR-REWARD-ALREADY-DISTRIBUTED)
    
    (try! (as-contract (stx-transfer? (get calculated-reward-amount target-report) tx-sender tx-sender)))
    
    (map-set whistleblower-reports report-identifier
      (merge target-report {reward-distribution-completed: true}))
    
    ;; Update anonymous reporter statistics
    (let ((anonymous-statistics (map-get? anonymous-reporter-statistics (get cryptographic-identity-hash target-report))))
      (match anonymous-statistics
        stats (map-set anonymous-reporter-statistics (get cryptographic-identity-hash target-report)
          (merge stats {
            cumulative-rewards-earned: (+ (get cumulative-rewards-earned stats) (get calculated-reward-amount target-report))
          }))
        true))
    
    (ok true)))

;; CASE CLOSURE AND ADMINISTRATIVE FUNCTIONS

;; Close completed investigation case
(define-public (close-investigation-case (report-identifier uint))
  (let ((target-report (unwrap! (map-get? whistleblower-reports report-identifier) ERR-REPORT-NOT-FOUND)))
    (asserts! (validate-report-identifier report-identifier) ERR-INVALID-REPORT-DATA)
    (asserts! (check-administrator-authorization tx-sender) ERR-UNAUTHORIZED-ACCESS)
    
    (map-set whistleblower-reports report-identifier
      (merge target-report {current-status: report-status-investigation-closed}))
    
    (ok true)))

;; Grant investigator authorization
(define-public (authorize-case-investigator (investigator-address principal))
  (begin
    (asserts! (validate-principal-address investigator-address) ERR-INVALID-PRINCIPAL-ADDRESS)
    (asserts! (check-administrator-authorization tx-sender) ERR-UNAUTHORIZED-ACCESS)
    (map-set authorized-case-investigators investigator-address true)
    (ok true)))

;; Revoke investigator authorization
(define-public (revoke-investigator-authorization (investigator-address principal))
  (begin
    (asserts! (validate-principal-address investigator-address) ERR-INVALID-PRINCIPAL-ADDRESS)
    (asserts! (check-administrator-authorization tx-sender) ERR-UNAUTHORIZED-ACCESS)
    (map-delete authorized-case-investigators investigator-address)
    (ok true)))

;; Grant platform administrator privileges
(define-public (authorize-platform-administrator (admin-address principal))
  (begin
    (asserts! (validate-principal-address admin-address) ERR-INVALID-PRINCIPAL-ADDRESS)
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (map-set authorized-platform-administrators admin-address true)
    (ok true)))

;; TREASURY MANAGEMENT FUNCTIONS

;; Add funds to platform treasury for rewards
(define-public (contribute-to-platform-treasury (contribution-amount uint))
  (begin
    (asserts! (validate-transaction-amount contribution-amount) ERR-INVALID-TRANSFER-AMOUNT)
    (try! (stx-transfer? contribution-amount tx-sender (as-contract tx-sender)))
    (var-set platform-treasury-balance (+ (var-get platform-treasury-balance) contribution-amount))
    (ok true)))

;; Emergency verifier stake withdrawal (admin dispute resolution)
(define-public (emergency-withdraw-verifier-stake (verifier-address principal))
  (let ((verifier-profile (unwrap! (map-get? community-verifier-profiles verifier-address) ERR-UNAUTHORIZED-ACCESS)))
    (asserts! (validate-principal-address verifier-address) ERR-INVALID-PRINCIPAL-ADDRESS)
    (asserts! (check-administrator-authorization tx-sender) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (> (get staked-verification-amount verifier-profile) u0) ERR-INVALID-TRANSFER-AMOUNT)
    
    (try! (as-contract (stx-transfer? (get staked-verification-amount verifier-profile) tx-sender verifier-address)))
    
    (map-delete community-verifier-profiles verifier-address)
    (var-set platform-treasury-balance (- (var-get platform-treasury-balance) (get staked-verification-amount verifier-profile)))
    
    (ok true)))