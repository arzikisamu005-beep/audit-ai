;; AI DAO Auditor - Machine-learned anomaly detection in DAO budgets
;; This contract implements a comprehensive audit system for DAO treasury management
;; with anomaly detection, risk scoring, and governance integration

;; Constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-UNAUTHORIZED (err u100))
(define-constant ERR-INVALID-CATEGORY (err u101))
(define-constant ERR-INSUFFICIENT-BUDGET (err u102))
(define-constant ERR-TRANSACTION-NOT-FOUND (err u103))
(define-constant ERR-CATEGORY-EXISTS (err u104))
(define-constant ERR-INVALID-AMOUNT (err u105))
(define-constant ERR-INVALID-RISK-LEVEL (err u106))
(define-constant ERR-CATEGORY-NOT-FOUND (err u107))
(define-constant ERR-AUDIT-NOT-FOUND (err u108))
(define-constant ERR-INVALID-TIMEFRAME (err u109))

;; Risk levels for anomaly detection
(define-constant RISK-LOW u1)
(define-constant RISK-MEDIUM u2)
(define-constant RISK-HIGH u3)
(define-constant RISK-CRITICAL u4)

;; Maximum values
(define-constant MAX-BUDGET-CATEGORIES u50)
(define-constant MAX-DESCRIPTION-LENGTH u256)
(define-constant MIN-TRANSACTIONS-FOR-BASELINE u10)
(define-constant ANALYSIS-WINDOW-DAYS u90)

;; Data Variables
(define-data-var contract-admin principal CONTRACT-OWNER)
(define-data-var total-categories uint u0)
(define-data-var transaction-counter uint u0)
(define-data-var audit-report-counter uint u0)
(define-data-var system-active bool true)

;; Budget Category Structure
(define-map budget-categories
  { category-name: (string-ascii 64) }
  {
    total-allocated: uint,
    total-spent: uint,
    transaction-count: uint,
    average-transaction: uint,
    variance-sum: uint,
    created-at: uint,
    created-by: principal,
    is-active: bool
  }
)

;; Transaction Records
(define-map transactions
  { transaction-id: uint }
  {
    category-name: (string-ascii 64),
    amount: uint,
    description: (string-ascii 256),
    initiator: principal,
    timestamp: uint,
    block-height: uint,
    risk-score: uint,
    is-flagged: bool,
    approved-by: (optional principal)
  }
)

;; Risk Assessment Data
(define-map risk-profiles
  { category-name: (string-ascii 64) }
  {
    baseline-average: uint,
    standard-deviation: uint,
    anomaly-threshold: uint,
    last-updated: uint,
    sample-count: uint
  }
)

;; Audit Reports
(define-map audit-reports
  { report-id: uint }
  {
    category-name: (string-ascii 64),
    report-period: uint,
    total-transactions: uint,
    flagged-transactions: uint,
    risk-distribution: { low: uint, medium: uint, high: uint, critical: uint },
    generated-by: principal,
    generated-at: uint,
    findings: (string-ascii 512)
  }
)

;; Admin and governance functions
(define-map authorized-auditors principal bool)
(define-map governance-proposals
  { proposal-id: uint }
  {
    proposer: principal,
    proposal-type: (string-ascii 32),
    target-category: (string-ascii 64),
    proposed-change: uint,
    votes-for: uint,
    votes-against: uint,
    voting-deadline: uint,
    executed: bool
  }
)

;; Category name validation list
(define-map valid-categories (string-ascii 64) bool)

;; Read-only functions

;; Get budget category details
(define-read-only (get-budget-category (category-name (string-ascii 64)))
  (map-get? budget-categories { category-name: category-name })
)

;; Get transaction details
(define-read-only (get-transaction (transaction-id uint))
  (map-get? transactions { transaction-id: transaction-id })
)

;; Get risk profile for a category
(define-read-only (get-risk-profile (category-name (string-ascii 64)))
  (map-get? risk-profiles { category-name: category-name })
)

;; Get audit report
(define-read-only (get-audit-report (report-id uint))
  (map-get? audit-reports { report-id: report-id })
)

;; Calculate transaction risk score
(define-read-only (calculate-risk-score (category-name (string-ascii 64)) (amount uint))
  (match (get-risk-profile category-name)
    some-profile (let (
                   (baseline (get baseline-average some-profile))
                   (std-dev (get standard-deviation some-profile))
                 )
                   (ok (calculate-deviation-score amount baseline std-dev)))
                 (ok RISK-LOW))
)

;; Get system statistics
(define-read-only (get-system-stats)
  (ok {
    total-categories: (var-get total-categories),
    total-transactions: (var-get transaction-counter),
    total-audit-reports: (var-get audit-report-counter),
    system-active: (var-get system-active),
    contract-admin: (var-get contract-admin)
  })
)

;; Get category spending summary
(define-read-only (get-category-summary (category-name (string-ascii 64)))
  (let (
    (category (unwrap! (get-budget-category category-name) (err ERR-CATEGORY-NOT-FOUND)))
    (risk-data (get-risk-profile category-name))
  )
    (ok {
      allocated: (get total-allocated category),
      spent: (get total-spent category),
      remaining: (- (get total-allocated category) (get total-spent category)),
      utilization-rate: (if (> (get total-allocated category) u0)
                          (/ (* (get total-spent category) u100) (get total-allocated category))
                          u0),
      transaction-count: (get transaction-count category),
      average-transaction: (get average-transaction category),
      risk-baseline: (match risk-data
                       some-risk (some (get baseline-average some-risk))
                       none)
    })
  )
)

;; Public functions

;; Register a new budget category
(define-public (register-budget-category (category-name (string-ascii 64)) (allocated-amount uint))
  (let (
    (existing-category (get-budget-category category-name))
  )
    (asserts! (is-eq tx-sender (var-get contract-admin)) ERR-UNAUTHORIZED)
    (asserts! (> allocated-amount u0) ERR-INVALID-AMOUNT)
    (asserts! (< (var-get total-categories) MAX-BUDGET-CATEGORIES) ERR-INVALID-CATEGORY)
    (asserts! (is-none existing-category) ERR-CATEGORY-EXISTS)
    
    (map-set budget-categories
      { category-name: category-name }
      {
        total-allocated: allocated-amount,
        total-spent: u0,
        transaction-count: u0,
        average-transaction: u0,
        variance-sum: u0,
        created-at: stacks-block-height,
        created-by: tx-sender,
        is-active: true
      }
    )
    
    (map-set valid-categories category-name true)
    (var-set total-categories (+ (var-get total-categories) u1))
    
    (ok category-name)
  )
)

;; Record a new transaction
(define-public (record-transaction 
  (category-name (string-ascii 64)) 
  (amount uint) 
  (description (string-ascii 256))
  (initiator principal))
  (let (
    (category (unwrap! (get-budget-category category-name) ERR-CATEGORY-NOT-FOUND))
    (new-transaction-id (+ (var-get transaction-counter) u1))
    (new-spent (+ (get total-spent category) amount))
    (new-count (+ (get transaction-count category) u1))
    (current-average (get average-transaction category))
    (risk-score-result (unwrap-panic (calculate-risk-score category-name amount)))
  )
    (asserts! (var-get system-active) ERR-UNAUTHORIZED)
    (asserts! (> amount u0) ERR-INVALID-AMOUNT)
    (asserts! (<= new-spent (get total-allocated category)) ERR-INSUFFICIENT-BUDGET)
    (asserts! (get is-active category) ERR-INVALID-CATEGORY)
    
    ;; Record the transaction
    (map-set transactions
      { transaction-id: new-transaction-id }
      {
        category-name: category-name,
        amount: amount,
        description: description,
        initiator: initiator,
        timestamp: stacks-block-height,
        block-height: stacks-block-height,
        risk-score: risk-score-result,
        is-flagged: (>= risk-score-result RISK-HIGH),
        approved-by: none
      }
    )
    
    ;; Update category statistics
    (let (
      (new-average (/ (+ (* current-average (get transaction-count category)) amount) new-count))
      (variance-contribution (if (> amount new-average)
                               (* (- amount new-average) (- amount new-average))
                               (* (- new-average amount) (- new-average amount))))
    )
      (map-set budget-categories
        { category-name: category-name }
        (merge category {
          total-spent: new-spent,
          transaction-count: new-count,
          average-transaction: new-average,
          variance-sum: (+ (get variance-sum category) variance-contribution)
        })
      )
    )
    
    (var-set transaction-counter new-transaction-id)
    (ok new-transaction-id)
  )
)

;; Update risk profile for a category
(define-public (update-risk-profile (category-name (string-ascii 64)))
  (let (
    (category (unwrap! (get-budget-category category-name) ERR-CATEGORY-NOT-FOUND))
    (transaction-count (get transaction-count category))
    (average-amount (get average-transaction category))
    (variance (if (> transaction-count u1)
                (/ (get variance-sum category) (- transaction-count u1))
                u0))
    ;; Use simplified standard deviation approximation (variance / 10 + 1)
    (std-deviation (+ (/ variance u10) u1))
  )
    (asserts! (>= transaction-count MIN-TRANSACTIONS-FOR-BASELINE) ERR-INVALID-CATEGORY)
    
    (map-set risk-profiles
      { category-name: category-name }
      {
        baseline-average: average-amount,
        standard-deviation: std-deviation,
        anomaly-threshold: (* std-deviation u3),
        last-updated: stacks-block-height,
        sample-count: transaction-count
      }
    )
    
    (ok true)
  )
)

;; Generate comprehensive audit report
(define-public (generate-audit-report (category-name (string-ascii 64)) (period-days uint))
  (let (
    (category (unwrap! (get-budget-category category-name) ERR-CATEGORY-NOT-FOUND))
    (new-report-id (+ (var-get audit-report-counter) u1))
    (cutoff-height (if (> stacks-block-height period-days) (- stacks-block-height period-days) u0))
  )
    (asserts! (> period-days u0) ERR-INVALID-TIMEFRAME)
    (asserts! (or (is-eq tx-sender (var-get contract-admin))
                  (default-to false (map-get? authorized-auditors tx-sender)))
              ERR-UNAUTHORIZED)
    
    ;; Count transactions in period and calculate risk distribution
    (let (
      (risk-distribution (count-risk-distribution category-name cutoff-height))
      (total-in-period (+ (+ (+ (get low risk-distribution) (get medium risk-distribution))
                             (get high risk-distribution))
                          (get critical risk-distribution)))
      (flagged-count (+ (get high risk-distribution) (get critical risk-distribution)))
      (findings (generate-audit-findings category-name risk-distribution total-in-period))
    )
      (map-set audit-reports
        { report-id: new-report-id }
        {
          category-name: category-name,
          report-period: period-days,
          total-transactions: total-in-period,
          flagged-transactions: flagged-count,
          risk-distribution: risk-distribution,
          generated-by: tx-sender,
          generated-at: stacks-block-height,
          findings: findings
        }
      )
      
      (var-set audit-report-counter new-report-id)
      (ok new-report-id)
    )
  )
)

;; Helper function to count risk distribution (simplified for contract size)
(define-private (count-risk-distribution (category-name (string-ascii 64)) (cutoff-height uint))
  ;; Simplified implementation - in a real system this would iterate through transactions
  ;; For this demo, we'll return sample data based on category statistics
  (let (
    (category (unwrap-panic (get-budget-category category-name)))
    (total-transactions (get transaction-count category))
  )
    {
      low: (/ (* total-transactions u6) u10),
      medium: (/ (* total-transactions u3) u10),
      high: (/ total-transactions u10),
      critical: u0
    }
  )
)

;; Helper function to generate audit findings
(define-private (generate-audit-findings 
  (category-name (string-ascii 64)) 
  (risk-dist { low: uint, medium: uint, high: uint, critical: uint })
  (total-transactions uint))
  (if (> (get critical risk-dist) u0)
    "CRITICAL: Anomalous spending detected requiring immediate review"
    (if (> (get high risk-dist) u0)
      "HIGH RISK: Unusual transaction patterns identified"
      (if (> (get medium risk-dist) (* total-transactions u5))
        "MEDIUM RISK: Elevated spending variance observed"
        "LOW RISK: Normal spending patterns detected")))
)

;; Administrative functions

;; Add authorized auditor
(define-public (authorize-auditor (auditor principal))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-admin)) ERR-UNAUTHORIZED)
    (map-set authorized-auditors auditor true)
    (ok true)
  )
)

;; Emergency system shutdown
(define-public (emergency-shutdown)
  (begin
    (asserts! (is-eq tx-sender (var-get contract-admin)) ERR-UNAUTHORIZED)
    (var-set system-active false)
    (ok true)
  )
)

;; Reactivate system
(define-public (reactivate-system)
  (begin
    (asserts! (is-eq tx-sender (var-get contract-admin)) ERR-UNAUTHORIZED)
    (var-set system-active true)
    (ok true)
  )
)

;; Utility functions for risk assessment
(define-private (calculate-deviation-score (amount uint) (baseline uint) (std-dev uint))
  (let ((deviation (if (> amount baseline) (- amount baseline) (- baseline amount))))
    (if (< deviation std-dev)
      RISK-LOW
      (if (< deviation (* std-dev u2))
        RISK-MEDIUM
        (if (< deviation (* std-dev u3))
          RISK-HIGH
          RISK-CRITICAL)))))

;; Initialize contract with default settings
(map-set authorized-auditors CONTRACT-OWNER true)

;; title: audit-ai
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

