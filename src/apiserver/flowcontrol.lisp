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
  (executing 0) (queues (make-hash-table)) (dispatches 0))

(defstruct flowcontrol-queue
  (waiting '()) (executing 0) (served 0))

(defvar *flowcontrol-seats* (make-hash-table :test #'equal)
  "From priority level UID to its FLOWCONTROL-LEVEL-STATE.")

(defun flowcontrol-level-limits (levels)
  "Return a table from each limited level's UID to its (seats queues queue-length hand-size).
A level's seats are its nominal share of the server's seats, at least one; a Reject level
has no queues, and a Queue level upstream's defaults of 64 queues of 50, hands of 8."
  (let* ((limited (remove-if-not (lambda (level) (hash-table-p (table-get level "spec" "limited"))) levels))
         (shares (lambda (level) (or (table-get level "spec" "limited" "nominalConcurrencyShares") 30)))
         (total (reduce #'+ (mapcar shares limited)))
         (table (make-hash-table :test #'equal)))
    (dolist (level limited table)
      (let* ((response (table-get level "spec" "limited" "limitResponse"))
             (queuing (and (hash-table-p response) (equal "Queue" (gethash "type" response))
                           (or (gethash "queuing" response) (core-object))))
             (queues (if queuing (max 1 (gethash "queues" queuing 64)) 0)))
        (setf (gethash (gethash "uid" (gethash "metadata" level)) table)
              (list (max 1 (if (plusp total) (ceiling (* +flowcontrol-server-seats+ (funcall shares level)) total) 1))
                    queues
                    (if queuing (gethash "queueLengthLimit" queuing 50) 0)
                    (if queuing (max 1 (min queues (gethash "handSize" queuing 8))) 0)))))))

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
  "The index of the queue FLOW joins: of the queues dealt to it, the one holding fewest requests."
  (let ((best nil) (best-load nil))
    (dolist (index (flowcontrol-deal-hand (flowcontrol-flow-hash flow) queues hand-size) best)
      (let* ((queue (flowcontrol-queue-at state index))
             (load (+ (length (flowcontrol-queue-waiting queue)) (flowcontrol-queue-executing queue))))
        (when (or (null best-load) (< load best-load))
          (setf best index best-load load))))))

(defun flowcontrol-waiting-p (state)
  (loop for queue being the hash-values of (flowcontrol-state-queues state)
        thereis (flowcontrol-queue-waiting queue)))

(defun flowcontrol-dispatch (state limit)
  "Hand LIMIT's free seats to waiting requests, each to the head of the queue with the fewest
requests running, the one served longest ago first among equals."
  (loop while (< (flowcontrol-state-executing state) limit)
        do (let ((chosen nil))
             (loop for queue being the hash-values of (flowcontrol-state-queues state)
                   when (and (flowcontrol-queue-waiting queue)
                             (or (null chosen)
                                 (< (flowcontrol-queue-executing queue) (flowcontrol-queue-executing chosen))
                                 (and (= (flowcontrol-queue-executing queue) (flowcontrol-queue-executing chosen))
                                      (< (flowcontrol-queue-served queue) (flowcontrol-queue-served chosen)))))
                     do (setf chosen queue))
             (unless chosen (return))
             (let ((waiter (pop (flowcontrol-queue-waiting chosen))))
               (setf (car waiter) t)
               (incf (flowcontrol-state-executing state))
               (incf (flowcontrol-queue-executing chosen))
               (setf (flowcontrol-queue-served chosen) (incf (flowcontrol-state-dispatches state)))))))

(defun flowcontrol-acquire-seat (level entry &optional flow)
  "Take one of LEVEL's seats as ENTRY, its (seats queues queue-length hand-size), allows,
for a request of FLOW, waiting in FLOW's queue when the seats are all taken. Returns the
queue's index, or NIL for a level without queues, to give back with the seat."
  (destructuring-bind (limit queues queue-length hand-size) entry
    (bt:with-lock-held (*flowcontrol-seats-lock*)
      (let* ((state (or (gethash level *flowcontrol-seats*)
                        (setf (gethash level *flowcontrol-seats*) (make-flowcontrol-level-state))))
             (index (and (plusp queues) (flowcontrol-choose-queue state flow queues hand-size)))
             (queue (and index (flowcontrol-queue-at state index))))
        (cond
          ((and (< (flowcontrol-state-executing state) limit) (not (flowcontrol-waiting-p state)))
           (incf (flowcontrol-state-executing state))
           (when queue
             (incf (flowcontrol-queue-executing queue))
             (setf (flowcontrol-queue-served queue) (incf (flowcontrol-state-dispatches state)))))
          ((or (null queue) (>= (length (flowcontrol-queue-waiting queue)) queue-length))
           (flowcontrol-refuse))
          (t
           (let ((waiter (list nil))
                 (deadline (+ (get-internal-real-time) (* +flowcontrol-queue-wait-seconds+ internal-time-units-per-second))))
             (setf (flowcontrol-queue-waiting queue) (append (flowcontrol-queue-waiting queue) (list waiter)))
             (loop until (car waiter)
                   do (let ((left (/ (- deadline (get-internal-real-time)) internal-time-units-per-second)))
                        (when (<= left 0)
                          (setf (flowcontrol-queue-waiting queue) (delete waiter (flowcontrol-queue-waiting queue)))
                          (flowcontrol-refuse))
                        (bt:condition-wait *flowcontrol-seat-freed* *flowcontrol-seats-lock* :timeout left))))))
        index))))

(defun flowcontrol-release-seat (level entry &optional index)
  "Give back one of LEVEL's seats, taken from queue INDEX, and hand free seats to waiters."
  (bt:with-lock-held (*flowcontrol-seats-lock*)
    (let ((state (gethash level *flowcontrol-seats*)))
      (decf (flowcontrol-state-executing state))
      (when index (decf (flowcontrol-queue-executing (flowcontrol-queue-at state index))))
      (flowcontrol-dispatch state (first entry))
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

(defun flowcontrol-call-with-seat (store path method function)
  "Call FUNCTION holding a seat of the current request's priority level, when that level is limited."
  (let* ((level *flowcontrol-request-level*)
         (limits (and level (not (flowcontrol-long-running-p path method))
                      (call-with-brief-store-access
                       store path
                       (lambda () (flowcontrol-table store) (fifth *flowcontrol-snapshot*)))))
         (entry (and limits (gethash level limits))))
    (if (null entry)
        (funcall function)
        (let ((index (flowcontrol-acquire-seat level entry *flowcontrol-request-flow*)))
          (unwind-protect (funcall function)
            (flowcontrol-release-seat level entry index))))))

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
  "Publish each limited priority level's nominal seats, as upstream's metric does."
  (let* ((levels (list-core-resources store "prioritylevelconfigurations"))
         (limited (remove-if-not (lambda (level) (hash-table-p (table-get level "spec" "limited"))) levels))
         (total (reduce #'+ (mapcar (lambda (level) (or (table-get level "spec" "limited" "nominalConcurrencyShares") 30)) limited))))
    (with-output-to-string (out)
      (format out "# HELP apiserver_flowcontrol_nominal_limit_seats Nominal number of execution seats configured for each priority level~%")
      (format out "# TYPE apiserver_flowcontrol_nominal_limit_seats gauge~%")
      (dolist (level levels)
        (format out "apiserver_flowcontrol_nominal_limit_seats{priority_level=~S} ~D~%"
                (object-name level)
                (if (member level limited)
                    (ceiling (* +flowcontrol-server-seats+ (or (table-get level "spec" "limited" "nominalConcurrencyShares") 30))
                             (max 1 total))
                    0))))))
