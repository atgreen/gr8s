;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Decide whether a Pod's resource requests and node affinity fit a node, and
;;;; when none fits, which lower-priority Pods to preempt. Follows the upstream
;;;; default preemption plugin: remove every lower-priority Pod, reprieve as many
;;;; as still fit from the most important down, and reserve the node for the
;;;; preemptor while its victims terminate.

(in-package #:gr8s.resources)

(defparameter +node-pod-capacity+ 110
  "The Pod count a node advertises, matching the kubelet default.")

(defun filesystem-capacity-bytes (path)
  "Return the size of the filesystem holding PATH, or NIL when it cannot be measured."
  (sb-alien:with-alien ((fields (array sb-alien:unsigned-long 32)))
    (when (zerop (sb-alien:alien-funcall
                  (sb-alien:extern-alien "statvfs" (function sb-alien:int sb-alien:c-string (* t)))
                  path (sb-alien:addr fields)))
      ;; f_frsize and f_blocks are the second and third words of struct statvfs.
      (* (sb-alien:deref fields 1) (sb-alien:deref fields 2)))))

(defun node-reported-capacity ()
  "Measure the CPU, memory and storage this node's agent reports to the scheduler."
  (let ((capacity (core-object "cpu" (write-to-string (node-allocatable-cpu))
                               "memory" (policy-value-string (node-allocatable-memory) :binary)
                               "pods" (write-to-string +node-pod-capacity+)))
        (storage (filesystem-capacity-bytes "/var/lib")))
    (when storage (setf (gethash "ephemeral-storage" capacity) (policy-value-string storage :binary)))
    (maphash (lambda (name value) (setf (gethash name capacity) value)) (node-hugepage-capacity))
    capacity))

(defun node-reported-capacity-entries ()
  "Return the measured capacity as the protocol's map entries."
  (loop for name being the hash-keys of (node-reported-capacity) using (hash-value value)
        collect (cons name value)))

(defun node-capacity-from-entries (entries)
  "Return a capacity table from protocol map ENTRIES, or NIL when an older agent sent none."
  (when entries
    (let ((capacity (core-object)))
      (dolist (entry entries capacity)
        (setf (gethash (car entry) capacity) (cdr entry))))))

(defun pod-spec-priority (pod)
  "Return POD's admission-resolved integer priority."
  (gethash "priority" (gethash "spec" (pod-to-object pod)) 0))

(defun pod-preemption-allowed-p (pod)
  "Return whether POD's preemption policy lets it displace other Pods."
  (not (equal "Never" (gethash "preemptionPolicy" (gethash "spec" (pod-to-object pod))))))

(defun pod-requests-table (pod)
  "Return POD's exact effective requests, including overhead."
  (values (pod-spec-resource-totals (gethash "spec" (pod-to-object pod)))))

(defun node-allocatable-table (node)
  "Return NODE's exact allocatable amounts from its report and advertised extended resources."
  (let ((table (make-hash-table :test #'equal)))
    (dolist (source (list (or (node-record-allocatable node) (node-record-capacity node))
                          (node-record-extended-resources node)))
      (when source
        (maphash (lambda (name value) (setf (gethash name table) (policy-value value))) source)))
    table))

(defun node-charged-pods-unlocked (store node-name)
  "Return the Pods still occupying NODE-NAME, including ones shutting down."
  (loop for pod being the hash-values of (pod-store-pods store)
        when (and (equal node-name (pod-node-name pod))
                  (not (terminal-pod-phase-p (gethash (pod-uid pod) (pod-store-pod-observed-phases store)))))
          collect pod))

(defun nominated-pods-unlocked (store node-name pod)
  "Return other Pods reserving NODE-NAME that POD must not take resources from."
  (loop for other being the hash-values of (pod-store-pods store)
        when (and (not (equal (pod-uid other) (pod-uid pod)))
                  (null (pod-node-name other))
                  (equal node-name (gethash (pod-uid other) (pod-store-nominated-nodes store)))
                  (>= (pod-spec-priority other) (pod-spec-priority pod)))
          collect other))

(defun resource-fit-p (requests allocatable pods)
  "Return whether REQUESTS plus the list PODS fit ALLOCATABLE.
A node that has not reported CPU, memory or storage is unconstrained for that
resource; an extended resource it does not advertise has zero capacity."
  (let ((used (make-hash-table :test #'equal)))
    (dolist (pod pods)
      (maphash (lambda (name value) (incf (gethash name used 0) value)) (pod-requests-table pod)))
    (and (or (null (gethash "pods" allocatable))
             (<= (1+ (length pods)) (gethash "pods" allocatable)))
         (loop for name being the hash-keys of requests using (hash-value amount)
               always (or (zerop amount)
                          (multiple-value-bind (limit known) (gethash name allocatable)
                            (cond (known (<= (+ amount (gethash name used 0)) limit))
                                  ((or (extended-resource-name-p name) (hugepage-size name)) nil)
                                  (t t))))))))

(defun pod-dra-extended-resource-names (store pod)
  "The extended resources POD's DRA extended-resource claim provides (KEP-5004)."
  (let ((status (gethash "extendedResourceClaimStatus"
                         (gethash (pod-uid pod) (pod-store-pod-client-statuses store) (core-object)))))
    (and (hash-table-p status)
         (map 'list (lambda (mapping) (gethash "resourceName" mapping)) (gethash "requestMappings" status #())))))

(defun device-class-extended-resource-p (store name)
  "Whether a DeviceClass provides the extended resource NAME (KEP-5004): by its
spec.extendedResourceName, or implicitly as deviceclass.resource.kubernetes.io/<class>."
  (let ((implicit "deviceclass.resource.kubernetes.io/"))
    (if (uiop:string-prefix-p implicit name)
        (gethash (core-resource-key "deviceclasses" nil (subseq name (length implicit))) (pod-store-resources store))
        (loop for key being the hash-keys of (pod-store-resources store) using (hash-value class)
              thereis (and (equal "deviceclasses" (first key))
                           (equal name (gethash "extendedResourceName" (gethash "spec" class (core-object)))))))))

(defun pod-fits-node-unlocked (store pod node)
  "Return whether POD fits NODE alongside its Pods and higher-priority reservations. An extended
resource a DeviceClass provides is DRA-backed on a node that doesn't advertise it, as upstream
decides per node: it isn't counted against that node, since the devices are what the DRA
allocation checks, as upstream's NodeResourcesFit leaves them."
  (let ((requests (pod-requests-table pod)) (allocatable (node-allocatable-table node))
        (recorded (pod-dra-extended-resource-names store pod)))
    (loop for name in (loop for name being the hash-keys of requests collect name)
          do (when (and (extended-resource-name-p name)
                        (not (plusp (gethash name allocatable 0)))
                        (or (member name recorded :test #'equal) (device-class-extended-resource-p store name)))
               (remhash name requests)))
    (resource-fit-p requests allocatable
                    (append (node-charged-pods-unlocked store (node-record-name node))
                            (nominated-pods-unlocked store (node-record-name node) pod)))))

(defparameter +scoring-default-requests+ '(("cpu" . 1/10) ("memory" . 209715200))
  "What a Pod that requests no CPU or memory counts for when nodes are ranked, as the
upstream scheduler's non-zero defaults: 100m and 200Mi. It still fits anywhere, but
a node full of such Pods no longer ranks as empty.")

(defun pod-scoring-requests (pod)
  "POD's CPU and memory requests for ranking nodes, a missing one as the default."
  (let ((requests (pod-requests-table pod)))
    (loop for (name . default) in +scoring-default-requests+
          collect (cons name (let ((amount (gethash name requests 0))) (if (plusp amount) amount default))))))

(defun node-resource-score-unlocked (store pod node)
  "Rank NODE for POD as the upstream scheduler's default scores do, from 0 to 200:
least allocated (the CPU and memory left once POD and everything charged to NODE
are counted) plus balanced allocation (the two equally used). A node that has not
reported a resource is neutral for it (podster-ooc4)."
  (let ((allocatable (node-allocatable-table node))
        (used (make-hash-table :test #'equal))
        (fractions '()))
    (dolist (charged (cons pod (append (node-charged-pods-unlocked store (node-record-name node))
                                       (nominated-pods-unlocked store (node-record-name node) pod))))
      (loop for (name . amount) in (pod-scoring-requests charged) do (incf (gethash name used 0) amount)))
    (loop for (name) in +scoring-default-requests+
          for limit = (gethash name allocatable)
          do (push (if (and limit (plusp limit)) (min 1 (/ (gethash name used 0) limit)) 1/2) fractions))
    (let* ((least (* 100 (/ (loop for fraction in fractions sum (- 1 fraction)) (length fractions))))
           (spread (/ (abs (- (first fractions) (second fractions))) 2))
           (balanced (* 100 (- 1 spread))))
      (round (+ least balanced)))))

(defun node-selector-term-matches-p (term node)
  "Evaluate one NodeSelectorTerm against NODE's labels and name; an empty term matches nothing."
  (let ((labels (storage-node-labels node))
        (expressions (gethash "matchExpressions" term #()))
        (fields (gethash "matchFields" term #())))
    (and (or (plusp (length expressions)) (plusp (length fields)))
         (loop for requirement across expressions
               always (storage-requirement-matches-p requirement (gethash (gethash "key" requirement) labels)))
         (loop for requirement across fields
               always (storage-requirement-matches-p requirement (node-record-name node))))))

(defun pod-node-affinity (pod)
  "Return POD's nodeAffinity object, if any."
  (let ((affinity (gethash "affinity" (gethash "spec" (pod-to-object pod)))))
    (and affinity (gethash "nodeAffinity" affinity))))

(defun pod-node-affinity-matches-p (pod node)
  "Return whether NODE satisfies POD's required node affinity."
  (let* ((affinity (pod-node-affinity pod))
         (required (and affinity (gethash "requiredDuringSchedulingIgnoredDuringExecution" affinity))))
    (or (null required)
        (some (lambda (term) (node-selector-term-matches-p term node))
              (gethash "nodeSelectorTerms" required #())))))

(defun pod-node-preference-score (pod node)
  "Sum the weights of POD's preferred node affinity terms NODE satisfies."
  (let* ((affinity (pod-node-affinity pod))
         (preferred (and affinity (gethash "preferredDuringSchedulingIgnoredDuringExecution" affinity))))
    (if preferred
        (loop for entry across preferred
              when (node-selector-term-matches-p (gethash "preference" entry) node)
                sum (gethash "weight" entry))
        0)))

(defun pod-node-placeable-p (store pod node)
  "Return whether NODE satisfies every POD placement constraint other than resources."
  (and (node-record-runtime-ready-p node)
       (pod-node-taints-allow-p pod node)
       (pod-node-selector-matches-p pod node)
       (pod-node-affinity-matches-p pod node)
       (null (pod-affinity-failure-unlocked store pod node))
       (null (pod-topology-spread-failure-unlocked store pod node))
       (pod-host-ports-free-p store pod node)
       (pod-node-storage-compatible-p store pod node)
       (pod-dra-node-compatible-p store pod node)
       (pod-node-declared-features-match-p pod node)))

(defun pod-more-important-p (left right)
  "Order Pods by descending priority, then earliest creation, as the scheduler's reprieve does."
  (or (> (pod-spec-priority left) (pod-spec-priority right))
      (and (= (pod-spec-priority left) (pod-spec-priority right))
           (string< (gethash "creationTimestamp" (gethash "metadata" (pod-to-object left)) "")
                    (gethash "creationTimestamp" (gethash "metadata" (pod-to-object right)) "")))))

(defun preemption-budgets-unlocked (store)
  "Return every PodDisruptionBudget, read in place: victims may be in any namespace.
Call with STORE's lock held."
  (loop for key being the hash-keys of (pod-store-resources store) using (hash-value budget)
        when (equal "poddisruptionbudgets" (first key))
          collect budget))

(defun pdb-violating-pods (pods budgets)
  "Return those of PODS, taken in order, whose removal takes a budget among BUDGETS below zero,
as upstream's filterPodsWithPDBViolation counts: each Pod a budget selects spends one of its
disruptionsAllowed, unless the budget already lists it in disruptedPods. A Pod without labels,
a budget of another namespace and one with an empty selector match nothing."
  (let ((allowed (make-hash-table :test #'eq)))
    (dolist (budget budgets)
      (setf (gethash budget allowed) (gethash "disruptionsAllowed" (gethash "status" budget (core-object)) 0)))
    (loop for pod in pods
          for labels = (gethash "labels" (gethash "metadata" (pod-to-object pod)))
          when (and (hash-table-p labels) (plusp (hash-table-count labels))
                    (let ((violated nil))
                      (dolist (budget budgets violated)
                        (let* ((selector (gethash "selector" (gethash "spec" budget)))
                               (status (gethash "status" budget (core-object)))
                               (disrupted (gethash "disruptedPods" status)))
                          (when (and (equal (pod-namespace pod) (gethash "namespace" (gethash "metadata" budget)))
                                     (hash-table-p selector)
                                     (or (plusp (hash-table-count (gethash "matchLabels" selector (core-object))))
                                         (plusp (length (gethash "matchExpressions" selector #()))))
                                     (workload-selector-matches-p selector labels)
                                     (not (and (hash-table-p disrupted) (nth-value 1 (gethash (pod-name pod) disrupted)))))
                            (when (minusp (decf (gethash budget allowed)))
                              (setf violated t)))))))
            collect pod)))

(defvar *preemption-removed-pods* '()
  "The Pods a preemption plan being weighed would remove. The volume filters don't count them as
holding a claim, as upstream's VolumeRestrictions RemovePod takes a victim's claims away.")

(defun node-read-write-once-pod-holders-unlocked (store pod node)
  "The Pods on NODE holding a ReadWriteOncePod claim POD uses, which preempting there must remove."
  (remove-if-not (lambda (holder) (equal (pod-node-name holder) (node-record-name node)))
                 (pod-read-write-once-pod-holders-unlocked store pod)))

(defun node-preemptable-p (store pod node)
  "Whether preempting on NODE could place POD: it is placeable there, or would be once the
lower-priority Pods there holding a ReadWriteOncePod claim it uses are gone (KEP-2485)."
  (or (pod-node-placeable-p store pod node)
      (let ((holders (node-read-write-once-pod-holders-unlocked store pod node)))
        (and holders
             (every (lambda (holder) (< (pod-spec-priority holder) (pod-spec-priority pod))) holders)
             (let ((*preemption-removed-pods* holders)) (pod-node-placeable-p store pod node))))))

(defun node-preemption-victims-unlocked (store pod node &key budgets)
  "Return the fewest lower-priority Pods to remove so POD fits NODE; second value is success.
As upstream's SelectVictimsOnNode, Pods whose removal would violate one of BUDGETS, the
PodDisruptionBudgets, are reprieved first, and the third value counts those still victims."
  (let* ((priority (pod-spec-priority pod))
         (requests (pod-requests-table pod))
         (allocatable (node-allocatable-table node))
         ;; As upstream's VolumeRestrictions: a Pod here holding a ReadWriteOncePod claim POD uses
         ;; is always a victim, since reprieving it would bring the conflict back.
         (holders (node-read-write-once-pod-holders-unlocked store pod node))
         (occupants (set-difference (node-charged-pods-unlocked store (node-record-name node)) holders))
         ;; As upstream's SelectVictimsOnNode does, a lower-priority Pod already terminating
         ;; (another preemptor's victim) can be one of this Pod's victims too; it is
         ;; reprieved last, so live Pods are kept in preference to it.
         (removable (sort (remove-if-not (lambda (other) (< (pod-spec-priority other) priority)) occupants)
                          (lambda (left right)
                            (let ((left-going (deletion-requested-p left)) (right-going (deletion-requested-p right)))
                              (if (eq (not left-going) (not right-going))
                                  (pod-more-important-p left right)
                                  right-going)))))
         (kept (append (set-difference occupants removable)
                       (nominated-pods-unlocked store (node-record-name node) pod))))
    (unless (and (every (lambda (holder) (< (pod-spec-priority holder) priority)) holders)
                 (resource-fit-p requests allocatable kept))
      (return-from node-preemption-victims-unlocked (values nil nil)))
    (let* ((victims (reverse holders))
           (violating (pdb-violating-pods removable budgets))
           (violations 0))
      (dolist (candidate (append violating (remove-if (lambda (pod) (member pod violating :test #'eq)) removable)))
        (cond ((resource-fit-p requests allocatable (cons candidate kept))
               (push candidate kept))
              (t (push candidate victims)
                 (when (member candidate violating :test #'eq) (incf violations)))))
      (values (nreverse victims) t violations))))

(defun preemption-plan-better-p (left right)
  "Prefer the fewest PodDisruptionBudget violations, as upstream's pickOneNodeForPreemption
first does, then sacrificing the lowest priorities, then the fewest Pods, then a stable node name.
A plan is (violations node . victims)."
  (flet ((score (plan)
           (let ((victims (cddr plan)))
             (list (car plan)
                   (if victims (reduce #'max (mapcar #'pod-spec-priority victims)) most-negative-fixnum)
                   (reduce #'+ (mapcar #'pod-spec-priority victims))
                   (length victims)))))
    (loop for a in (score left) for b in (score right)
          do (cond ((< a b) (return t)) ((> a b) (return nil)))
          finally (return (string< (node-record-name (cadr left)) (node-record-name (cadr right)))))))

(defun pod-awaiting-preemption-p (store pod)
  "Return whether POD already preempted on its nominated node and its victims are still terminating."
  (let ((nominated (gethash (pod-uid pod) (pod-store-nominated-nodes store))))
    (and nominated
         (some (lambda (other)
                 (and (deletion-requested-p other) (< (pod-spec-priority other) (pod-spec-priority pod))))
               (node-charged-pods-unlocked store nominated)))))

(defun choose-preemption-unlocked (store pod nodes)
  "Return the best (node . victims) plan for POD over the placeable NODES, or NIL."
  (when (and (pod-preemption-allowed-p pod) (not (pod-awaiting-preemption-p store pod)))
    (let* ((budgets (preemption-budgets-unlocked store))
           (plans (loop for node in nodes
                        for (victims possible violations)
                          = (multiple-value-list (node-preemption-victims-unlocked store pod node :budgets budgets))
                        when (and possible victims) collect (list* violations node victims))))
      (when plans (cdr (first (sort plans #'preemption-plan-better-p)))))))

(defun record-pod-disruption-target (store pod reason message &key fail)
  "Durably give POD the DisruptionTarget condition with REASON and MESSAGE, as upstream's
controllers do before they remove a Pod, so Job podFailurePolicy rules can match it. With
FAIL, also mark a Pod that hasn't finished Failed, as upstream's Pod garbage collector does."
  (let* ((existing (with-store-lock (store)
                     (gethash (pod-uid pod) (pod-store-pod-client-statuses store))))
         (client (if existing (copy-core-object existing) (core-object))))
    (setf (gethash "conditions" client)
          (concatenate 'vector
                       (remove "DisruptionTarget" (gethash "conditions" client #())
                               :key (lambda (condition) (gethash "type" condition)) :test #'equal)
                       (vector (core-object "type" "DisruptionTarget" "status" "True"
                                            "reason" reason "message" message
                                            "lastTransitionTime" (current-timestamp)))))
    (when (and fail (not (member (gethash "phase" client) '("Succeeded" "Failed") :test #'equal)))
      (setf (gethash "phase" client) "Failed"))
    (save-pod-client-status store pod client)))

(defun preempt-pod (store victim)
  "Record why VICTIM is being removed, then begin its ordinary graceful deletion."
  (handler-case
      (progn
        (record-pod-disruption-target store victim "PreemptionByScheduler"
                                      "gr8s-scheduler: preempting to accommodate a higher priority pod")
        (mark-pod-deleting store (pod-namespace victim) (pod-name victim) :uid (pod-uid victim)))
    (kubernetes-error (condition)
      ;; The victim vanished or changed identity meanwhile, which frees the same resources.
      (unless (member (kubernetes-error-status-code condition) '(404 409)) (error condition)))))
