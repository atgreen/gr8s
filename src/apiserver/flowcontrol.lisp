;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Classify requests by FlowSchema and report the result in the response headers
;;;; upstream's clients read, limit each priority level to its share of the server's
;;;; seats, queueing or refusing what exceeds it, keep the mandatory exempt and
;;;; catch-all objects, report dangling references and publish each priority level's
;;;; nominal seats.

(in-package #:gr8s.apiserver)

(defparameter +flowcontrol-api-version+ "flowcontrol.apiserver.k8s.io/v1")
(defparameter +flowcontrol-server-seats+ 600
  "Upstream's default server concurrency limit, which limited levels share out.")
(defparameter +flowcontrol-refresh-units+ (floor internal-time-units-per-second 4)
  "Least time between rereading the FlowSchemas, since classification runs on every request.")

(defvar *flowcontrol-snapshot* nil
  "List of store, revision, read time, classification table and level limits, replaced as a whole.")

(defvar *flowcontrol-request-flow* nil
  "The flow the current request classified as: its FlowSchema's name and distinguisher.")

(defun flowcontrol-table (store)
  "Return (schema . level-uid) pairs in match order, rereading them only when something changed."
  (let ((snapshot *flowcontrol-snapshot*) (revision (pod-store-resource-revision store))
        (now (get-internal-real-time)))
    (if (and snapshot (eq store (first snapshot))
             (or (eql revision (second snapshot))
                 (< (- now (third snapshot)) +flowcontrol-refresh-units+)))
        (fourth snapshot)
        (let* ((levels (list-core-resources store "prioritylevelconfigurations"))
               (schemas (stable-sort
                         (sort (list-core-resources store "flowschemas") #'string< :key #'object-name)
                         #'< :key (lambda (schema) (gethash "matchingPrecedence" (gethash "spec" schema) 1000))))
               (table (loop for schema in schemas
                            for level = (find (gethash "name" (gethash "priorityLevelConfiguration" (gethash "spec" schema)))
                                              levels :key #'object-name :test #'equal)
                            when level
                              collect (cons schema (gethash "uid" (gethash "metadata" level))))))
          (setf *flowcontrol-snapshot* (list store revision now table (flowcontrol-level-limits levels)))
          table))))

(defun flowcontrol-listed-p (entries value wildcard)
  "Test whether a rule's list ENTRIES names VALUE or holds WILDCARD."
  (and (crd-array-p entries)
       (or (find wildcard entries :test #'equal) (find value entries :test #'equal))
       t))

(defun flowcontrol-subject-matches-p (subject username groups)
  "Test one Subject against a requester."
  (let ((kind (gethash "kind" subject)))
    (cond
      ((equal kind "User")
       (let ((name (table-get subject "user" "name"))) (or (equal name "*") (equal name username))))
      ((equal kind "Group")
       (let ((name (table-get subject "group" "name")))
         (or (equal name "*") (find name groups :test #'equal))))
      ((equal kind "ServiceAccount")
       (let ((namespace (table-get subject "serviceAccount" "namespace"))
             (name (table-get subject "serviceAccount" "name")))
         (multiple-value-bind (own-namespace own-name) (service-account-username-parts username)
           (and own-namespace (equal namespace own-namespace)
                (or (equal name "*") (equal name own-name)))))))))

(defun flowcontrol-url-matches-p (patterns path)
  "Test a request path against nonResourceURLs, where a trailing /* covers a whole subtree."
  (and (crd-array-p patterns)
       (some (lambda (pattern)
               (or (equal pattern "*") (equal pattern path)
                   (and (uiop:string-suffix-p pattern "/*")
                        (let ((prefix (subseq pattern 0 (1- (length pattern)))))
                          (or (uiop:string-prefix-p prefix path)
                              (equal path (subseq prefix 0 (1- (length prefix)))))))))
             patterns)))

(defun flowcontrol-rule-matches-p (rule username groups path verb group resource namespace)
  "Test one PolicyRulesWithSubjects against a request."
  (and (some (lambda (subject) (flowcontrol-subject-matches-p subject username groups))
             (or (gethash "subjects" rule) #()))
       (if resource
           (some (lambda (policy)
                   (and (flowcontrol-listed-p (gethash "verbs" policy) verb "*")
                        (flowcontrol-listed-p (gethash "apiGroups" policy) group "*")
                        (flowcontrol-listed-p (gethash "resources" policy) resource "*")
                        (if namespace
                            (flowcontrol-listed-p (gethash "namespaces" policy) namespace "*")
                            (eq t (gethash "clusterScope" policy)))))
                 (let ((rules (gethash "resourceRules" rule))) (if (crd-array-p rules) rules #())))
           (some (lambda (policy)
                   (and (flowcontrol-listed-p (gethash "verbs" policy) verb "*")
                        (flowcontrol-url-matches-p (gethash "nonResourceURLs" policy) path)))
                 (let ((rules (gethash "nonResourceRules" rule))) (if (crd-array-p rules) rules #()))))))

(defun flowcontrol-classify (store identity path method &optional watch)
  "Return the FlowSchema and priority level UIDs of a request, or NIL when nothing matches."
  (multiple-value-bind (verb group resource name namespace)
      (kubernetes-authorization-target path method :watch watch)
    (declare (ignore name))
    (let ((username (api-identity-username identity)) (groups (coerce (api-identity-groups identity) 'list)))
      (loop for (schema . level) in (flowcontrol-table store)
            do (when (some (lambda (rule)
                             (flowcontrol-rule-matches-p rule username groups path verb group resource namespace))
                           (or (gethash "rules" (gethash "spec" schema)) #()))
                 (return (values (gethash "uid" (gethash "metadata" schema)) level
                                 ;; The flow: the schema and, by its distinguisherMethod, the user or namespace.
                                 (format nil "~A~C~A" (object-name schema) (code-char 0)
                                         (let ((method (table-get schema "spec" "distinguisherMethod" "type")))
                                           (cond ((equal method "ByUser") username)
                                                 ((equal method "ByNamespace") (or namespace ""))
                                                 (t "")))))))))))

(defun flowcontrol-note-request (store identity path method)
  "Say on the response which FlowSchema and priority level this request classified as,
returning the level's UID; the request's flow goes in *FLOWCONTROL-REQUEST-FLOW*."
  (multiple-value-bind (schema level flow) (flowcontrol-classify store identity path method (true-parameter-p (hunchentoot:parameter "watch")))
    (setf *flowcontrol-request-flow* flow)
    (when schema
      (setf (hunchentoot:header-out "X-Kubernetes-PF-FlowSchema-UID") schema
            (hunchentoot:header-out "X-Kubernetes-PF-PriorityLevel-UID") level))
    level))

;;; Seats: each limited priority level may run its share of the server's seats at once.
;;; A request beyond that waits in one of its level's queues, if the level queues and that
;;; queue has room, for at most a quarter of the request timeout as upstream's does;
;;; otherwise it is refused with 429 and Retry-After. Exempt levels and long-running
;;; requests take no seat. As upstream's fair queuing does, a flow (its FlowSchema and
;;; distinguisher) is shuffle-sharded onto handSize of the level's queues and joins the
;;; shortest of them, and a freed seat goes to the queue with the fewest requests running,
;;; so one flow can't take a whole level. Queues are served by that least-running rule,
;;; not upstream's virtual finish times, and every request takes one seat.

(defparameter +flowcontrol-queue-wait-seconds+ 15
  "Longest a request waits for a seat, upstream's quarter of the 60 second request timeout.")

(defvar *flowcontrol-request-level* nil
  "The priority level UID the current request classified as, or NIL.")

(defvar *flowcontrol-seats-lock* (bt:make-lock "gr8s flowcontrol seats")
  "Guards *FLOWCONTROL-SEATS*.")

(defvar *flowcontrol-seat-freed* (bt:make-condition-variable :name "gr8s flowcontrol seat freed")
  "Signalled whenever a seat is handed to a waiting request.")

(defstruct (flowcontrol-level-state (:conc-name flowcontrol-state-))
  ;; EXECUTING counts BORROWED seats too; LENT are this level's own seats other levels hold.
  (executing 0) (borrowed 0) (lent 0) (queues (make-hash-table)) (dispatches 0)
  ;; Upstream's queue set virtual time: R, in seat-seconds, advances at the rate each active
  ;; queue would be served at, and is synced to real time whenever the level changes.
  (virtual-time 0d0) (synced (get-internal-real-time)) (robin -1) (enqueues 0)
  ;; Upstream's current concurrency limit, reallocated every 10s from the level's seat demand
  ;; (seats running plus waiting), integrated over time as its seatDemandIntegrator does.
  current-limit nominal
  (demand 0) (demand-since (get-internal-real-time)) (demand-last (get-internal-real-time))
  (demand-sum 0d0) (demand-sum2 0d0) (demand-max 0) (smoothed 0d0) (high-watermark 0))

(defstruct flowcontrol-queue
  ;; WAITING holds (dispatched-p lender width total-work arrival-r); SEATS are those its running
  ;; requests hold; NEXT-DISPATCH is the virtual time its next request may start at.
  (waiting '()) (executing 0) (served 0) (seats 0) (next-dispatch 0d0))

(defparameter +flowcontrol-estimated-service-seconds+ 3/1000
  "How long upstream's queue set expects a request to take before it ends, for fair queuing.")

(defun flowcontrol-request-work (width &optional (final-seats 0) (final-seconds 0))
  "A request's total work in seat-seconds, as upstream's completeWorkEstimate: its initial seats
for the estimated service time, plus its final seats for their additional latency."
  (float (+ (* (if (plusp final-seats) 1 width) +flowcontrol-estimated-service-seconds+)
            (* final-seats final-seconds))
         1d0))

(defun flowcontrol-sync-time (state limit)
  "Advance STATE's virtual time to now, as upstream's syncTimeLocked: at the seats asked for,
at most LIMIT, divided among the active queues, per second."
  (let* ((now (get-internal-real-time))
         (elapsed (/ (- now (flowcontrol-state-synced state)) internal-time-units-per-second))
         (requested 0) (active 0))
    (loop for queue being the hash-values of (flowcontrol-state-queues state)
          do (incf requested (+ (flowcontrol-queue-seats queue)
                                (loop for waiter in (flowcontrol-queue-waiting queue) sum (third waiter))))
             (when (or (flowcontrol-queue-waiting queue) (plusp (flowcontrol-queue-executing queue)))
               (incf active)))
    (setf (flowcontrol-state-synced state) now)
    (when (plusp active)
      (incf (flowcontrol-state-virtual-time state)
            (float (* (/ (min requested (max limit 1)) active) elapsed) 1d0)))))

(defun flowcontrol-bound-next-dispatch (queue)
  "As upstream's boundNextDispatchLocked: a queue's next request starts no earlier than it arrived."
  (let ((head (first (flowcontrol-queue-waiting queue))))
    (when (and head (< (flowcontrol-queue-next-dispatch queue) (fifth head)))
      (setf (flowcontrol-queue-next-dispatch queue) (fifth head)))))

(defvar *flowcontrol-seats* (make-hash-table :test #'equal)
  "From priority level UID to its FLOWCONTROL-LEVEL-STATE.")

(defun flowcontrol-level-shares (level)
  "LEVEL's nominalConcurrencyShares: a Limited level's (30 by default), an Exempt one's (0)."
  (if (hash-table-p (table-get level "spec" "limited"))
      (or (table-get level "spec" "limited" "nominalConcurrencyShares") 30)
      (or (table-get level "spec" "exempt" "nominalConcurrencyShares") 0)))

(defun flowcontrol-nominal-seats (level levels)
  "LEVEL's nominal seats, as upstream's NominalCL: its share of the server's seats among every
level's nominalConcurrencyShares, rounded up. A level with no shares has none of its own."
  (let ((total (reduce #'+ (mapcar #'flowcontrol-level-shares levels))))
    (if (plusp total)
        (ceiling (* +flowcontrol-server-seats+ (flowcontrol-level-shares level)) total)
        0)))

(defun flowcontrol-round-percent (seats percent)
  "PERCENT of SEATS rounded half away from zero, as upstream's math.Round."
  (floor (+ (* seats percent 1/100) 1/2)))

(defun flowcontrol-level-limits (levels)
  "Return a table from each limited level's UID to its (seats queues queue-length hand-size
lendable borrowing-limit). Seats are the level's nominal share of the server's seats; it may
lend lendablePercent of them when idle and borrow up to borrowingLimitPercent more, without
limit when that is unset. A Reject level has no queues, and a Queue level upstream's defaults
of 64 queues of 50, hands of 8."
  (let ((table (make-hash-table :test #'equal)))
    (dolist (level levels table)
      (let ((limited (table-get level "spec" "limited")) (exempt (table-get level "spec" "exempt")))
        ;; An Exempt level runs everything at once, but its demand still claims seats when they are
        ;; reallocated: (seats 0 0 0 lendable nil :exempt).
        (when (and (not (hash-table-p limited)) (equal "Exempt" (table-get level "spec" "type")))
          (let ((seats (flowcontrol-nominal-seats level levels)))
            (setf (gethash (gethash "uid" (gethash "metadata" level)) table)
                  (list seats 0 0 0
                        (flowcontrol-round-percent seats (or (and (hash-table-p exempt) (gethash "lendablePercent" exempt)) 0))
                        nil :exempt))))
        (when (hash-table-p limited)
          (let* ((response (gethash "limitResponse" limited))
                 (queuing (and (hash-table-p response) (equal "Queue" (gethash "type" response))
                               (or (gethash "queuing" response) (core-object))))
                 (queues (if queuing (max 1 (gethash "queues" queuing 64)) 0))
                 (seats (flowcontrol-nominal-seats level levels))
                 (borrowing (gethash "borrowingLimitPercent" limited)))
            (setf (gethash (gethash "uid" (gethash "metadata" level)) table)
                  (list seats
                        queues
                        (if queuing (gethash "queueLengthLimit" queuing 50) 0)
                        (if queuing (max 1 (min queues (gethash "handSize" queuing 8))) 0)
                        (flowcontrol-round-percent seats (or (gethash "lendablePercent" limited) 0))
                        (and (integerp borrowing) (flowcontrol-round-percent seats borrowing))))))))))

(defun flowcontrol-flow-hash (flow)
  "FLOW's 64-bit hash, the first eight bytes of its SHA-256 read little-endian."
  (let ((digest (ironclad:digest-sequence :sha256 (trivial-utf-8:string-to-utf-8-bytes (or flow "")))))
    (loop for index from 0 below 8 sum (ash (aref digest index) (* 8 index)))))

(defun flowcontrol-deal-hand (hash deck hand)
  "The HAND distinct queue indexes below DECK that upstream's shuffle-sharding dealer gives HASH."
  (let ((remainders (make-array hand)))
    (dotimes (i hand)
      (multiple-value-bind (next remainder) (floor hash (- deck i))
        (setf (aref remainders i) remainder hash next)))
    (loop for i from 0 below hand
          collect (let ((card (aref remainders i)))
                    (loop for j from i above 0
                          do (when (>= card (aref remainders (1- j))) (incf card)))
                    card))))

(defun flowcontrol-queue-at (state index)
  (or (gethash index (flowcontrol-state-queues state))
      (setf (gethash index (flowcontrol-state-queues state)) (make-flowcontrol-queue))))

(defun flowcontrol-choose-queue (state flow queues hand-size)
  "The index of the queue FLOW joins, as upstream's shuffleShardLocked: of the queues dealt to
it, looked at from an offset that turns with each request, the one with the least work waiting."
  (let* ((hand (flowcontrol-deal-hand (flowcontrol-flow-hash flow) queues hand-size))
         (offset (mod (flowcontrol-state-enqueues state) (length hand)))
         (best nil) (best-work nil))
    (incf (flowcontrol-state-enqueues state))
    (dotimes (i (length hand) best)
      (let* ((index (nth (mod (+ offset i) (length hand)) hand))
             (work (loop for waiter in (flowcontrol-queue-waiting (flowcontrol-queue-at state index)) sum (fourth waiter))))
        (when (or (null best-work) (< work best-work))
          (setf best index best-work work))))))

(defun flowcontrol-waiting-p (state)
  (loop for queue being the hash-values of (flowcontrol-state-queues state)
        thereis (flowcontrol-queue-waiting queue)))

(defun flowcontrol-level-state (level)
  (or (gethash level *flowcontrol-seats*)
      (setf (gethash level *flowcontrol-seats*) (make-flowcontrol-level-state))))

(defun flowcontrol-current-limit (state entry)
  "STATE's current concurrency limit, upstream's currentCL: half its lendable seats lent to begin
with, as a new queue set is introduced, until demand reallocates them."
  (let ((nominal (first entry)))
    (unless (and (flowcontrol-state-current-limit state) (eql nominal (flowcontrol-state-nominal state)))
      (setf (flowcontrol-state-nominal state) nominal
            (flowcontrol-state-current-limit state) (- nominal (floor (or (fifth entry) 0) 2))))
    (flowcontrol-state-current-limit state)))

(defun flowcontrol-own-seat-free-p (state entry &optional (width 1))
  "Whether STATE's level can start a request WIDTH seats wide, as upstream's canAccommodateSeats:
within its current limit, or, wider than that limit, when nothing else runs."
  (let ((limit (flowcontrol-current-limit state entry)))
    (or (<= (+ (flowcontrol-state-executing state) width) limit)
        (and (> width limit) (zerop (flowcontrol-state-executing state))))))

(defun flowcontrol-take-seat (level state entry limits &optional (width 1))
  "Take WIDTH of LEVEL's seats when its current limit has room. Returns (values taken-p nil)."
  (declare (ignore level limits))
  (when (flowcontrol-own-seat-free-p state entry width)
    (incf (flowcontrol-state-executing state) width)
    (values t nil)))

;;; Seat demand and reallocation, as upstream's updateBorrowing every 10 seconds

(defparameter +flowcontrol-reallocation-seconds+ 10 "Upstream's borrowingAdjustmentPeriod.")

(defparameter +flowcontrol-demand-smoothing+ 0.977d0 "Upstream's seatDemandSmoothingCoefficient.")

(defvar *flowcontrol-reallocated* (get-internal-real-time) "When seats were last reallocated.")

(defun flowcontrol-note-demand (state)
  "Integrate STATE's seat demand up to now and take its new value, seats running plus waiting."
  (let* ((now (get-internal-real-time))
         (elapsed (/ (float (- now (flowcontrol-state-demand-last state)) 1d0) internal-time-units-per-second))
         (old (flowcontrol-state-demand state))
         (new (+ (flowcontrol-state-executing state)
                 (loop for queue being the hash-values of (flowcontrol-state-queues state)
                       sum (loop for waiter in (flowcontrol-queue-waiting queue) sum (third waiter))))))
    (incf (flowcontrol-state-demand-sum state) (* old elapsed))
    (incf (flowcontrol-state-demand-sum2 state) (* old old elapsed))
    (setf (flowcontrol-state-demand-last state) now
          (flowcontrol-state-demand state) new
          (flowcontrol-state-demand-max state) (max (flowcontrol-state-demand-max state) new))))

(defun flowcontrol-take-demand-stats (state)
  "Update STATE's demand statistics from what was integrated since the last reallocation, as
upstream's seatDemandStats.update, and start integrating afresh."
  (flowcontrol-note-demand state)
  (let* ((now (get-internal-real-time))
         (duration (/ (float (- now (flowcontrol-state-demand-since state)) 1d0) internal-time-units-per-second)))
    (setf (flowcontrol-state-high-watermark state) (round (flowcontrol-state-demand-max state)))
    (when (plusp duration)
      (let* ((average (/ (flowcontrol-state-demand-sum state) duration))
             (deviation (sqrt (max 0d0 (- (/ (flowcontrol-state-demand-sum2 state) duration) (* average average)))))
             (envelope (+ average deviation)))
        (setf (flowcontrol-state-smoothed state)
              (max envelope (+ (* +flowcontrol-demand-smoothing+ (flowcontrol-state-smoothed state))
                               (* (- 1 +flowcontrol-demand-smoothing+) envelope))))))
    (setf (flowcontrol-state-demand-since state) now (flowcontrol-state-demand-sum state) 0d0
          (flowcontrol-state-demand-sum2 state) 0d0 (flowcontrol-state-demand-max state) (flowcontrol-state-demand state))))

(defun flowcontrol-allocate (required items)
  "Upstream's computeConcurrencyAllocation: shares of REQUIRED for ITEMS, (target lower upper)
each, proportional to their targets by one fair proportion but each within its bounds."
  (let* ((targets (mapcar (lambda (item) (max (first item) 0.001d0)) items))
         (lows (mapcar #'second items)) (highs (mapcar #'third items))
         (low-sum (reduce #'+ lows)) (high-sum (reduce #'+ highs)) (target-sum (reduce #'+ targets))
         (relative-lows (mapcar #'/ lows targets)) (relative-highs (mapcar #'/ highs targets))
         (epsilon 1d-7))
    (flet ((clamp (proportion)
             (loop for target in targets for low in lows for high in highs
                   collect (max low (min high (* proportion target))))))
      (cond
        ((null items) '())
        ((zerop required) (make-list (length items) :initial-element 0))
        ((> (- low-sum required) (- epsilon)) lows)
        ((> (- required high-sum) (- epsilon)) highs)
        (t
         (let ((fair (/ required target-sum)))
           (if (and (<= (reduce #'max relative-lows) fair) (<= fair (reduce #'min relative-highs)))
               (mapcar (lambda (target) (* fair target)) targets)
               ;; Raise the proportion across the bounds in ascending order, as upstream does,
               ;; until the clamped shares sum to REQUIRED.
               (let* ((bounds (coerce (sort (append (loop for low in relative-lows for target in targets
                                                          collect (list low target t))
                                                    (loop for high in relative-highs for target in targets
                                                          collect (list high target nil)))
                                            #'< :key #'first)
                                      'vector))
                      (sum low-sum) (proportion (reduce #'min relative-lows))
                      (sensitive-sum 0d0) (delta-sum 0d0) (sensitive 0) (delta 0) (next-index 0))
                 (loop while (< sum required)
                       do (let ((next-bound 0))
                            (loop
                              (incf sensitive-sum delta-sum)
                              (incf sensitive delta)
                              (when (>= next-index (length bounds)) (return-from flowcontrol-allocate (clamp proportion)))
                              (destructuring-bind (bound target lower) (aref bounds next-index)
                                (setf next-bound bound delta (if lower 1 -1) delta-sum (if lower target (- target))))
                              (incf next-index)
                              (when (> next-bound proportion) (return)))
                            (if (zerop sensitive)
                                (setf proportion next-bound)
                                (let ((reach (+ proportion (/ (- required sum) sensitive-sum))))
                                  (when (<= reach next-bound)
                                    (setf proportion reach)
                                    (return))
                                  (incf sum (* (- next-bound proportion) sensitive-sum))
                                  (setf proportion next-bound)))))
                 (clamp proportion)))))))))

(defun flowcontrol-reallocate (limits)
  "Set every level's current limit in LIMITS from its seat demand, as upstream's
updateBorrowingLocked: an Exempt level keeps what it used at most, a limited one at least its
unlendable seats and as many of its own as it used, and what is left is shared out by
smoothed demand within each level's borrowing limit."
  (let ((nominal-sum 0) (remaining 0) (items '()) (min-sum 0) (min-current-sum 0) (exempt '()))
    (maphash (lambda (level entry)
               (destructuring-bind (nominal queues queue-length hand-size &optional lendable borrowing exempt-p) entry
                 (declare (ignore queues queue-length hand-size))
                 (let* ((state (flowcontrol-level-state level))
                        (min-limit (- nominal (or lendable 0)))
                        (max-limit (+ nominal (or borrowing +flowcontrol-server-seats+))))
                   (flowcontrol-current-limit state entry)
                   (flowcontrol-take-demand-stats state)
                   (incf nominal-sum nominal)
                   (if exempt-p
                       (let ((current (max min-limit (flowcontrol-state-high-watermark state))))
                         (push (cons level current) exempt)
                         (decf remaining current))
                       (let ((min-current (max min-limit (min nominal (flowcontrol-state-high-watermark state)))))
                         (push (list level min-limit min-current max-limit
                                     (max min-current (flowcontrol-state-smoothed state)))
                               items)
                         (incf min-sum min-limit)
                         (incf min-current-sum min-current))))))
             limits)
    (incf remaining nominal-sum)
    (loop for (level . current) in exempt do (setf (flowcontrol-state-current-limit (flowcontrol-level-state level)) current))
    (let ((allocations
            (cond ((<= remaining min-sum) (mapcar #'second items))
                  ((<= remaining min-current-sum)
                   (let ((share (/ (- remaining min-sum) (- min-current-sum min-sum))))
                     (loop for (nil min-limit min-current) in items
                           collect (+ min-limit (round (* (- min-current min-limit) share))))))
                  (t (flowcontrol-allocate nominal-sum (loop for (nil nil min-current max-limit target) in items
                                                             collect (list target min-current max-limit)))))))
      (loop for item in items for allocation in allocations
            do (setf (flowcontrol-state-current-limit (flowcontrol-level-state (first item))) (round allocation))))
    ;; Grown limits may start waiting requests.
    (maphash (lambda (level entry)
               (let ((state (flowcontrol-level-state level)))
                 (when (flowcontrol-waiting-p state) (flowcontrol-dispatch level state entry limits))))
             limits)))

(defun flowcontrol-maybe-reallocate (limits)
  "Reallocate seats when the period has passed since they last were. Call with the seats lock."
  (when (and limits (>= (- (get-internal-real-time) *flowcontrol-reallocated*)
                        (* +flowcontrol-reallocation-seconds+ internal-time-units-per-second)))
    (setf *flowcontrol-reallocated* (get-internal-real-time))
    (flowcontrol-reallocate limits)))

(defun flowcontrol-start-in-queue (state queue width work)
  "Note a request of WIDTH seats and WORK seat-seconds starting in QUEUE, as dispatchLocked."
  (incf (flowcontrol-queue-executing queue))
  (incf (flowcontrol-queue-seats queue) width)
  (incf (flowcontrol-queue-next-dispatch queue) work)
  (setf (flowcontrol-queue-served queue) (incf (flowcontrol-state-dispatches state)))
  (flowcontrol-bound-next-dispatch queue))

(defun flowcontrol-dispatch (level state entry limits)
  "Hand seats LEVEL can take to its waiting requests, as upstream's queue set dispatches: each to
the head of the queue whose virtual finish time, its next dispatch time plus the head's work, is
earliest, looked at round-robin from the last queue served."
  (flowcontrol-sync-time state (first entry))
  (loop
    (let* ((indexes (sort (loop for index being the hash-keys of (flowcontrol-state-queues state) collect index) #'<))
           (count (length indexes)) (chosen nil) (chosen-index nil) (finish nil))
      (when (zerop count) (return))
      (let ((start (or (position (flowcontrol-state-robin state) indexes) -1)))
        (loop for step from 1 to count
              for index = (nth (mod (+ start step) count) indexes)
              for queue = (gethash index (flowcontrol-state-queues state))
              for head = (first (flowcontrol-queue-waiting queue))
              do (when head
                   (let ((candidate (+ (flowcontrol-queue-next-dispatch queue) (fourth head))))
                     (when (or (null finish) (< candidate finish))
                       (setf finish candidate chosen queue chosen-index index))))))
      (unless chosen (return))
      ;; A wide request at the head waits for as many seats as it takes.
      (multiple-value-bind (taken lender)
          (flowcontrol-take-seat level state entry limits (third (first (flowcontrol-queue-waiting chosen))))
        (unless taken (return))
        (let ((waiter (pop (flowcontrol-queue-waiting chosen))))
          (setf (first waiter) t (second waiter) lender (flowcontrol-state-robin state) chosen-index)
          (flowcontrol-start-in-queue state chosen (third waiter) (fourth waiter)))))))

(defun flowcontrol-acquire-seat (level entry &optional flow limits (width 1) (work (flowcontrol-request-work width)))
  "Take WIDTH of LEVEL's seats as ENTRY, its (seats queues queue-length hand-size lendable
borrowing-limit), and its current limit allow, for a request of FLOW and WORK seat-seconds; wait
in FLOW's queue when there are too few. LIMITS, every level's entry, is what seats are
reallocated among every 10 seconds. Returns the ticket, (queue-index nil width started), to give
back with them."
  (destructuring-bind (limit queues queue-length hand-size &rest lending) entry
    (declare (ignore lending))
    (bt:with-lock-held (*flowcontrol-seats-lock*)
      (let* ((state (flowcontrol-level-state level))
             (index (and (plusp queues) (flowcontrol-choose-queue state flow queues hand-size)))
             (queue (and index (flowcontrol-queue-at state index))))
        (flowcontrol-sync-time state limit)
        (flowcontrol-maybe-reallocate limits)
        ;; As enqueueToBoundLocked: an idle queue's requests start at the current virtual time.
        (when (and queue (null (flowcontrol-queue-waiting queue)) (zerop (flowcontrol-queue-executing queue)))
          (setf (flowcontrol-queue-next-dispatch queue) (flowcontrol-state-virtual-time state)))
        (multiple-value-bind (taken lender)
            (and (not (flowcontrol-waiting-p state)) (flowcontrol-take-seat level state entry limits width))
          (cond
            (taken
             (when queue (flowcontrol-start-in-queue state queue width work))
             (flowcontrol-note-demand state)
             (list index lender width (get-internal-real-time)))
            ((or (null queue) (>= (length (flowcontrol-queue-waiting queue)) queue-length))
             (flowcontrol-refuse))
            (t
             (let ((waiter (list nil nil width work (flowcontrol-state-virtual-time state)))
                   (deadline (+ (get-internal-real-time) (* +flowcontrol-queue-wait-seconds+ internal-time-units-per-second))))
               (setf (flowcontrol-queue-waiting queue) (append (flowcontrol-queue-waiting queue) (list waiter)))
               (flowcontrol-note-demand state)
               (loop until (first waiter)
                     do (let ((left (/ (- deadline (get-internal-real-time)) internal-time-units-per-second)))
                          (when (<= left 0)
                            (setf (flowcontrol-queue-waiting queue) (delete waiter (flowcontrol-queue-waiting queue)))
                            (flowcontrol-note-demand state)
                            (flowcontrol-refuse))
                          (bt:condition-wait *flowcontrol-seat-freed* *flowcontrol-seats-lock* :timeout left)))
               (list index (second waiter) width (get-internal-real-time))))))))))

(defun flowcontrol-acquire-exempt-seats (level width)
  "Note WIDTH seats an Exempt LEVEL's request runs on, which nothing limits but its demand counts
when seats are reallocated. Returns the ticket to give back."
  (bt:with-lock-held (*flowcontrol-seats-lock*)
    (let ((state (flowcontrol-level-state level)))
      (incf (flowcontrol-state-executing state) width)
      (flowcontrol-note-demand state)
      (list nil nil width nil))))

(defun flowcontrol-release-seat (level entry &optional ticket limits)
  "Give back LEVEL's seats TICKET names, and hand the seats that frees to waiting requests, of
this level or, once seats are reallocated, of others."
  (bt:with-lock-held (*flowcontrol-seats-lock*)
    (let ((state (flowcontrol-level-state level))
          (index (first ticket)) (width (or (third ticket) 1)))
      (flowcontrol-sync-time state (first entry))
      (decf (flowcontrol-state-executing state) width)
      (when index
        (let ((queue (flowcontrol-queue-at state index)))
          (decf (flowcontrol-queue-executing queue))
          (decf (flowcontrol-queue-seats queue) width)
          ;; As finishRequestLocked: the queue is credited, or charged, for the difference
          ;; between the service time it was charged and the one the request took.
          (when (fourth ticket)
            (decf (flowcontrol-queue-next-dispatch queue)
                  (float (* width (- +flowcontrol-estimated-service-seconds+
                                     (/ (- (get-internal-real-time) (fourth ticket)) internal-time-units-per-second)))
                         1d0)))
          (flowcontrol-bound-next-dispatch queue)))
      (flowcontrol-dispatch level state entry limits)
      (flowcontrol-note-demand state)
      (flowcontrol-maybe-reallocate limits)
      (when limits
        (maphash (lambda (other other-entry)
                   (unless (equal other level)
                     (let ((other-state (gethash other *flowcontrol-seats*)))
                       (when (and other-state (flowcontrol-waiting-p other-state))
                         (flowcontrol-dispatch other other-state other-entry limits)))))
                 limits))
      (sb-thread:condition-broadcast *flowcontrol-seat-freed*))))

(defun flowcontrol-long-running-p (path method)
  "Recognize the requests upstream's long-running check exempts: watches, proxies,
and the exec, attach, port-forward and log subresources."
  (or (true-parameter-p (hunchentoot:get-parameter "watch"))
      (and (eq method :get) (search "/watch/" path))
      (cl-ppcre:scan "/(proxy|exec|attach|portforward|log)(/|$)" path)
      (and (eq method :get) (equal (hunchentoot:get-parameter "follow") "true"))))

(defun flowcontrol-refuse ()
  "Refuse a request its priority level has no room for, as upstream does."
  (when (boundp 'hunchentoot:*reply*)
    (setf (hunchentoot:header-out "Retry-After") "1"))
  (core-resource-error 429 "TooManyRequests" "Too many requests, please try again later."))

(defparameter +flowcontrol-bytes-per-seat+ 100000
  "How many bytes of listed objects one seat covers, as upstream's size-based list estimate.")

(defparameter +flowcontrol-cached-list-max-bytes+ 1000000
  "The most memory a list served from memory is charged for, as upstream's
cacheWithStreamingMaxMemoryUsage: gr8s serves every list as upstream's watch cache does.")

(defparameter +flowcontrol-maximum-list-seats+ 100
  "The most seats one list request takes, as upstream's MaximumListSeatsLimit.")

(defparameter +flowcontrol-maximum-mutating-seats+ 10
  "The most seats one mutating request takes, as upstream's MaximumMutatingSeatsLimit.")

(defparameter +flowcontrol-watches-per-seat+ 10
  "How many watchers one seat of a mutating request's event delivery covers, as upstream's WatchesPerSeat.")

(defparameter +flowcontrol-event-seconds+ 5/1000
  "How long delivering one event to one seat's watchers takes, as upstream's EventAdditionalDuration.")

(defvar *flowcontrol-watch-counts* (make-hash-table :test #'equal)
  "From \"group/resource\" to the watches open on it, which upstream's mutating work estimator reads.")

(defvar *flowcontrol-watch-lock* (bt:make-lock "gr8s flowcontrol watches"))

(defvar *flowcontrol-object-sizes* (make-hash-table :test #'equal)
  "From resource to (measured-at . average serialized bytes), the storage stats upstream reads.")

(defparameter +flowcontrol-object-size-seconds+ 10 "How long a measured average object size stands.")

(defparameter +flowcontrol-object-size-sample+ 50 "How many objects an average size is measured from.")

(defun flowcontrol-stored-objects (store resource)
  "The objects of RESOURCE STORE holds."
  (if (equal resource "pods")
      (loop for pod being the hash-values of (pod-store-pods store) collect pod)
      (loop for key being the hash-keys of (pod-store-resources store) using (hash-value object)
            when (equal resource (first key)) collect object)))

(defun flowcontrol-stored-object-count (store resource)
  "How many objects of RESOURCE STORE holds, as the storage object counts upstream's list
estimator reads."
  (if (equal resource "pods")
      (hash-table-count (pod-store-pods store))
      (loop for key being the hash-keys of (pod-store-resources store)
            count (equal resource (first key)))))

(defun flowcontrol-average-object-size (store resource)
  "The average serialized size of RESOURCE's objects, measured from a sample and kept a while,
as upstream's storage stats estimate it."
  (let ((now (get-internal-real-time)) (cached (gethash resource *flowcontrol-object-sizes*)))
    (if (and cached (< (- now (car cached)) (* +flowcontrol-object-size-seconds+ internal-time-units-per-second)))
        (cdr cached)
        (let* ((objects (flowcontrol-stored-objects store resource))
               (sample (subseq objects 0 (min (length objects) +flowcontrol-object-size-sample+)))
               (average (if sample
                            (ceiling (loop for object in sample
                                           sum (length (gr8s.resources:stringify-to-utf-8-bytes
                                                        (if (hash-table-p object) object (pod-to-object object)))))
                                     (length sample))
                            0)))
          (setf (gethash resource *flowcontrol-object-sizes*) (cons now average))
          average))))

(defun flowcontrol-list-width (objects average-size level-seats)
  "The seats a list returning OBJECTS of AVERAGE-SIZE bytes takes in a level of LEVEL-SEATS, as
upstream's size-based estimate for a list served from its watch cache: the memory they use, at
most 1MB, per 100KB, at least one and at most the level's seats and 100."
  (max 1 (min (ceiling (min (* objects average-size) +flowcontrol-cached-list-max-bytes+) +flowcontrol-bytes-per-seat+)
              +flowcontrol-maximum-list-seats+ (max 1 level-seats))))

(defun flowcontrol-watch-key (group resource)
  "The key watches of RESOURCE in GROUP are counted under: the resource without its subresource."
  (format nil "~A/~A" (or group "") (subseq resource 0 (or (position #\/ resource) (length resource)))))

(defun flowcontrol-watch-count (group resource)
  (bt:with-lock-held (*flowcontrol-watch-lock*)
    (gethash (flowcontrol-watch-key group resource) *flowcontrol-watch-counts* 0)))

(defun call-with-flowcontrol-watch-counted (group resource function)
  "Call FUNCTION, a watch of RESOURCE in GROUP, counting it among the open watches meanwhile."
  (let ((key (flowcontrol-watch-key group resource)))
    (bt:with-lock-held (*flowcontrol-watch-lock*) (incf (gethash key *flowcontrol-watch-counts* 0)))
    (unwind-protect (funcall function)
      (bt:with-lock-held (*flowcontrol-watch-lock*)
        (when (<= (decf (gethash key *flowcontrol-watch-counts* 0)) 0)
          (remhash key *flowcontrol-watch-counts*))))))

(defun flowcontrol-mutating-estimate (watchers level-seats)
  "(values final-seats additional-seconds) for a mutating request whose events WATCHERS watches
receive, as upstream's mutating work estimator: none below ten watchers, else a seat per ten,
at most ten and the level's seats, held as long after the request as delivering the events
takes, five milliseconds per seat of the whole work."
  (if (< watchers +flowcontrol-watches-per-seat+)
      (values 0 0)
      (let* ((seats (ceiling watchers +flowcontrol-watches-per-seat+))
             (capped (max 1 (min seats +flowcontrol-maximum-mutating-seats+ (max 1 level-seats)))))
        (values capped (/ (* seats +flowcontrol-event-seconds+) capped)))))

(defun flowcontrol-request-estimate (store path method entry)
  "(values seats additional-seconds) for a request, as upstream's work estimator charges it. A
list takes seats for the memory its objects use. A create, update, patch or delete takes one,
or the seats delivering its events to the resource's watchers takes, held that much longer;
creating a ServiceAccount token makes no event. Anything else takes one."
  (multiple-value-bind (verb group resource) (kubernetes-authorization-target path method)
    (cond
      ((not (stringp resource)) (values 1 0))
      ((equal verb "list")
       (let* ((count (with-store-lock (store) (flowcontrol-stored-object-count store resource)))
              (limit (ignore-errors (parse-integer (hunchentoot:get-parameter "limit"))))
              (objects (if (and limit (plusp limit)) (min limit count) count))
              (size (if (plusp objects) (with-store-lock (store) (flowcontrol-average-object-size store resource)) 0)))
         (values (flowcontrol-list-width objects size (first entry)) 0)))
      ((and (member verb '("create" "update" "patch" "delete") :test #'equal)
            (not (equal resource "serviceaccounts/token")))
       (multiple-value-bind (final seconds) (flowcontrol-mutating-estimate (flowcontrol-watch-count group resource) (first entry))
         (values (max 1 final) seconds)))
      (t (values 1 0)))))

(defvar *flowcontrol-watch-initialized* nil
  "A function a watch handler calls once it has sent its initial events, as upstream's watch
initialization signal, giving back the seats its initialization took; NIL outside a watch.")

(defun flowcontrol-note-watch-initialized ()
  "Tell API Priority and Fairness the current watch has finished initializing."
  (let ((signal *flowcontrol-watch-initialized*))
    (when signal (funcall signal))))

(defun flowcontrol-watch-estimate (store resource entry)
  "The seats a watch of RESOURCE takes while it initializes, as upstream's list work estimator
charges a watch: a list's worth, from the watch cache, when it sends initial events
(sendInitialEvents, or resourceVersion unset or 0), else one."
  (let ((send-initial (hunchentoot:get-parameter "sendInitialEvents"))
        (version (or (hunchentoot:get-parameter "resourceVersion") "")))
    (if (or (true-parameter-p send-initial) (member version '("" "0") :test #'equal))
        (let* ((count (with-store-lock (store) (flowcontrol-stored-object-count store resource)))
               (size (if (plusp count) (with-store-lock (store) (flowcontrol-average-object-size store resource)) 0)))
          (flowcontrol-list-width count size (first entry)))
        1)))

(defun flowcontrol-call-with-watch (store path level limits entry group resource function)
  "Call FUNCTION, a watch of RESOURCE in GROUP, counted among the open watches. In a limited
level it holds the seats its initialization takes until the handler signals that it has sent
its initial events, or ends, as upstream's filter holds them."
  (call-with-flowcontrol-watch-counted
   group resource
   (lambda ()
     (if (or (null entry) (eq :exempt (seventh entry)))
         (funcall function)
         (let* ((width (or (ignore-errors
                            (call-with-brief-store-access
                             store path (lambda () (flowcontrol-watch-estimate store (subseq resource 0 (or (position #\/ resource) (length resource))) entry))))
                           1))
                (ticket (flowcontrol-acquire-seat level entry *flowcontrol-request-flow* limits width))
                (released nil)
                (release (lambda ()
                           (unless released
                             (setf released t)
                             (flowcontrol-release-seat level entry ticket limits)))))
           (unwind-protect (let ((*flowcontrol-watch-initialized* release)) (funcall function))
             (funcall release)))))))

(defun flowcontrol-call-with-seat (store path method function)
  "Call FUNCTION holding the seats the current request takes in its priority level, when that
level is limited. A mutating request with watchers keeps its seats a little after it ends, as
upstream's queue set does while its events go out, and a watch is counted while it is open."
  (when (and (eq method :get) (flowcontrol-long-running-p path method))
    (multiple-value-bind (verb group resource)
        (ignore-errors (kubernetes-authorization-target (remove-watch-segment path) method :watch t))
      (when (and (equal verb "watch") (stringp resource) (apiserver-watch-request-p path))
        (let* ((level *flowcontrol-request-level*)
               (limits (and level (call-with-brief-store-access
                                   store path
                                   (lambda () (flowcontrol-table store) (fifth *flowcontrol-snapshot*))))))
          (return-from flowcontrol-call-with-seat
            (flowcontrol-call-with-watch store path level limits (and limits (gethash level limits))
                                         group resource function))))))
  (let* ((level *flowcontrol-request-level*)
         (limits (and level (not (flowcontrol-long-running-p path method))
                      (call-with-brief-store-access
                       store path
                       (lambda () (flowcontrol-table store) (fifth *flowcontrol-snapshot*)))))
         (entry (and limits (gethash level limits))))
    (cond
      ((null entry) (funcall function))
      ((eq :exempt (seventh entry))
       (let ((ticket (flowcontrol-acquire-exempt-seats level 1)))
         (unwind-protect (funcall function)
           (flowcontrol-release-seat level entry ticket limits))))
      (t
        (destructuring-bind (&optional (width 1) (seconds 0))
            (ignore-errors
             (multiple-value-list
              (call-with-brief-store-access
               store path (lambda () (flowcontrol-request-estimate store path method entry)))))
          (let ((ticket (flowcontrol-acquire-seat level entry *flowcontrol-request-flow* limits (or width 1)
                                              (flowcontrol-request-work (or width 1)
                                                                        (if (plusp (or seconds 0)) width 0)
                                                                        (or seconds 0))))
                (released nil))
            (unwind-protect
                 (prog1 (funcall function)
                   (when (and seconds (plusp seconds))
                     (setf released t)
                     (sb-ext:schedule-timer
                      (sb-ext:make-timer (lambda () (flowcontrol-release-seat level entry ticket limits))
                                         :name "gr8s flowcontrol event delivery" :thread t)
                      seconds)))
              (unless released (flowcontrol-release-seat level entry ticket limits)))))))))

;;; Mandatory objects and status

(defun flowcontrol-all-rule ()
  "Build the rule that matches every request of every user."
  (core-object
   "subjects" (vector (core-object "kind" "Group" "group" (core-object "name" "system:authenticated"))
                      (core-object "kind" "Group" "group" (core-object "name" "system:unauthenticated")))
   "resourceRules" (vector (core-object "verbs" #("*") "apiGroups" #("*") "resources" #("*")
                                        "clusterScope" t "namespaces" #("*")))
   "nonResourceRules" (vector (core-object "verbs" #("*") "nonResourceURLs" #("*")))))

(defun flowcontrol-mandatory-objects ()
  "List (collection . object) for the objects upstream's API server always keeps."
  (flet ((object (kind name spec)
           (core-object "apiVersion" +flowcontrol-api-version+ "kind" kind
                        "metadata" (core-object "name" name) "spec" spec)))
    (list
     (cons "prioritylevelconfigurations"
           (object "PriorityLevelConfiguration" "exempt"
                   (core-object "type" "Exempt" "exempt" (core-object "nominalConcurrencyShares" 0 "lendablePercent" 0))))
     (cons "prioritylevelconfigurations"
           (object "PriorityLevelConfiguration" "catch-all"
                   (core-object "type" "Limited"
                                "limited" (core-object "nominalConcurrencyShares" 5 "lendablePercent" 0
                                                       "limitResponse" (core-object "type" "Reject")))))
     (cons "flowschemas"
           (object "FlowSchema" "exempt"
                   (core-object "matchingPrecedence" 1
                                "priorityLevelConfiguration" (core-object "name" "exempt")
                                "rules" (vector (let ((rule (flowcontrol-all-rule)))
                                                  (setf (gethash "subjects" rule)
                                                        (vector (core-object "kind" "Group" "group" (core-object "name" "system:masters"))))
                                                  rule)))))
     (cons "flowschemas"
           (object "FlowSchema" "catch-all"
                   (core-object "matchingPrecedence" 10000
                                "priorityLevelConfiguration" (core-object "name" "catch-all")
                                "distinguisherMethod" (core-object "type" "ByUser")
                                "rules" (vector (flowcontrol-all-rule))))))))

(defun flowcontrol-dangling-condition (schema levels)
  "Return the Dangling condition SCHEMA should now report, reusing its old one when true to it."
  (let* ((name (gethash "name" (gethash "priorityLevelConfiguration" (gethash "spec" schema))))
         (dangling (not (find name levels :key #'object-name :test #'equal)))
         (status (if dangling "True" "False"))
         (old (find "Dangling" (or (table-get schema "status" "conditions") #())
                    :test #'equal :key (lambda (condition) (gethash "type" condition)))))
    (if (and old (equal status (gethash "status" old)))
        old
        (core-object "type" "Dangling" "status" status "lastTransitionTime" (current-timestamp)
                     "reason" (if dangling "NotFound" "Found")
                     "message" (if dangling
                                   (format nil "This FlowSchema references the PriorityLevelConfiguration object named ~S but there is no such object" name)
                                   (format nil "This FlowSchema references the PriorityLevelConfiguration object named ~S and it exists" name))))))

(defun reconcile-flowcontrol (store)
  "Restore the mandatory objects and keep every FlowSchema's Dangling condition true."
  (let ((*apply-update-manager* nil))
    (dolist (entry (flowcontrol-mandatory-objects))
      (destructuring-bind (collection . object) entry
        (handler-case (get-core-resource store collection nil (object-name object))
          (kubernetes-error (condition)
            (when (= 404 (kubernetes-error-status-code condition))
              (handler-case (create-core-resource store collection object nil)
                (kubernetes-error () nil)))))))
    (let ((levels (list-core-resources store "prioritylevelconfigurations")))
      (dolist (schema (list-core-resources store "flowschemas"))
        (let ((condition (flowcontrol-dangling-condition schema levels))
              (current (or (table-get schema "status" "conditions") #())))
          (unless (find condition current :test #'eq)
            (handler-case
                (let ((*typed-api-status-write* t))
                  (update-core-resource
                   store "flowschemas" nil (object-name schema)
                   (lambda (object)
                     (let ((status (or (table-get object "status") (core-object))))
                       (setf (gethash "conditions" status)
                             (concatenate 'vector
                                          (remove "Dangling" (or (gethash "conditions" status) #())
                                                  :test #'equal :key (lambda (entry) (gethash "type" entry)))
                                          (vector condition))
                             (gethash "status" object) status)
                       object))))
              ;; Lost a race with a writer: the next pass looks again.
              (kubernetes-error () nil))))))))

(defun flowcontrol-metrics-text (store)
  "Publish each priority level's nominal seats, as upstream's metric does."
  (let ((levels (list-core-resources store "prioritylevelconfigurations")))
    (with-output-to-string (out)
      (format out "# HELP apiserver_flowcontrol_nominal_limit_seats Nominal number of execution seats configured for each priority level~%")
      (format out "# TYPE apiserver_flowcontrol_nominal_limit_seats gauge~%")
      (dolist (level levels)
        (format out "apiserver_flowcontrol_nominal_limit_seats{priority_level=~S} ~D~%"
                (object-name level) (flowcontrol-nominal-seats level levels))))))
