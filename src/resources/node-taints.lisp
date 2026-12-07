;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Enforce Node taints and the unschedulable flag. The scheduler refuses a Pod
;;;; that does not tolerate a node's NoSchedule and NoExecute taints, and a
;;;; control-plane pass evicts running Pods that do not tolerate a NoExecute
;;;; taint, once any finite tolerationSeconds has passed since it was noticed.

(in-package #:gr8s.resources)

(defun validate-node-taints (spec)
  "Validate and normalize SPEC's taints, requiring unique key and effect pairs."
  (when (eq (gethash "taints" spec) 'null) (remhash "taints" spec))
  (let ((taints (gethash "taints" spec #())) (seen nil))
    (unless (and (vectorp taints) (not (stringp taints)))
      (core-resource-error 422 "Invalid" "spec.taints must be an array"))
    (loop for taint across taints
          do (drop-null-fields (require-object taint "taint"))
             (reject-unsupported-fields taint '("key" "value" "effect" "timeAdded") "taint")
             (unless (core-qualified-key-p (gethash "key" taint))
               (core-resource-error 422 "Invalid" "spec.taints key ~S is invalid" (gethash "key" taint)))
             (unless (core-label-name-p (gethash "value" taint "") :empty t)
               (core-resource-error 422 "Invalid" "spec.taints value ~S is invalid" (gethash "value" taint)))
             (unless (member (gethash "effect" taint) '("NoSchedule" "PreferNoSchedule" "NoExecute") :test #'equal)
               (core-resource-error 422 "Invalid" "spec.taints effect ~S is invalid" (gethash "effect" taint)))
             (let ((identity (cons (gethash "key" taint) (gethash "effect" taint))))
               (when (member identity seen :test #'equal)
                 (core-resource-error 422 "Invalid" "spec.taints has a duplicate ~A:~A" (car identity) (cdr identity)))
               (push identity seen)))
    taints))

(defun parse-registration-taint (text)
  "One --register-with-taints entry, KEY=VALUE:EFFECT or KEY:EFFECT as the kubelet
   takes it, as a taint object. Signals for a malformed or invalid one."
  (let* ((colon (position #\: text :from-end t))
         (head (and colon (subseq text 0 colon)))
         (effect (and colon (subseq text (1+ colon))))
         (equals (and head (position #\= head)))
         (taint (core-object "key" (if equals (subseq head 0 equals) head)
                             "effect" effect)))
    (unless (and colon (plusp (length head)))
      (core-resource-error 422 "Invalid" "taint ~S must be KEY=VALUE:EFFECT or KEY:EFFECT" text))
    (when (and equals (< (1+ equals) (length head)))
      (setf (gethash "value" taint) (subseq head (1+ equals))))
    (validate-node-taints (core-object "taints" (vector taint)))
    taint))

(defun parse-registration-taints (entries)
  "ENTRIES (strings) as a vector of taint objects, each checked as a Node's are,
   with no key and effect twice."
  (let ((taints (map 'vector #'parse-registration-taint entries)))
    (validate-node-taints (core-object "taints" taints))
    taints))

(defun toleration-matches-taint-p (toleration taint)
  "Apply Kubernetes' toleration rules to one taint."
  (let ((effect (gethash "effect" toleration ""))
        (key (gethash "key" toleration ""))
        (operator (gethash "operator" toleration "Equal")))
    (and (or (equal effect "") (equal effect (gethash "effect" taint)))
         (or (and (equal key "") (equal operator "Exists")) (equal key (gethash "key" taint)))
         (or (equal operator "Exists")
             (equal (gethash "value" toleration "") (gethash "value" taint ""))))))

(defun spec-tolerations (spec)
  "Return Pod SPEC's tolerations as a vector."
  (let ((tolerations (gethash "tolerations" spec)))
    (if (and tolerations (not (eq tolerations 'null))) tolerations #())))

;;; Upstream's node lifecycle controller keeps taints on a Node that say what state it is
;;; in: node.kubernetes.io/unreachable when its kubelet stops reporting, not-ready when it
;;; reports it can't run Pods, unschedulable when it is cordoned, and one for each pressure
;;; condition. The scheduler and the NoExecute eviction read them as any other taint, so a
;;; Pod may tolerate a cordon, and a Pod on a node that has gone is evicted once its
;;; tolerationSeconds (300 by default) have passed and replaced elsewhere. gr8s derives them
;;; from the node's lease, runtime and pressure state rather than storing them: they show in
;;; the Node's spec.taints but a write never keeps them.

(defparameter +node-lifecycle-taint-keys+
  '("node.kubernetes.io/unreachable" "node.kubernetes.io/not-ready" "node.kubernetes.io/unschedulable"
    "node.kubernetes.io/memory-pressure" "node.kubernetes.io/disk-pressure" "node.kubernetes.io/pid-pressure")
  "The taint keys gr8s keeps on a Node from its state, as upstream's node lifecycle controller does.")

(defun node-lifecycle-taints (node &key (no-execute t))
  "Return the taints NODE's state calls for, as upstream's node lifecycle controller sets them.
A node whose agent no longer holds its lease is unreachable; one whose runtime is down is not
ready. NO-EXECUTE NIL leaves out their NoExecute taints, as upstream does while a disruption
takes out most of the cluster. A Node registered through the API has no agent and none."
  (if (node-record-api-only node)
      #()
      (let ((taints nil))
        (flet ((add (key effect &optional since)
                 (let ((taint (core-object "key" key "effect" effect)))
                   (when since (setf (gethash "timeAdded" taint) (current-timestamp since)))
                   (push taint taints))))
          (let ((down (cond ((not (node-record-ready-p node)) "node.kubernetes.io/unreachable")
                            ((node-record-runtime-down-message node) "node.kubernetes.io/not-ready"))))
            (when down
              (add down "NoSchedule")
              (when no-execute (add down "NoExecute" (node-record-last-heartbeat node)))))
          (when (node-record-unschedulable node) (add "node.kubernetes.io/unschedulable" "NoSchedule"))
          (when (node-record-memory-pressure node) (add "node.kubernetes.io/memory-pressure" "NoSchedule"))
          (when (node-record-disk-pressure node) (add "node.kubernetes.io/disk-pressure" "NoSchedule"))
          (when (node-record-pid-pressure node) (add "node.kubernetes.io/pid-pressure" "NoSchedule")))
        (coerce (nreverse taints) 'vector))))

(defun taint-identity-member-p (taint taints)
  "Whether TAINTS hold a taint of TAINT's key and effect."
  (find-if (lambda (other) (and (equal (gethash "key" other) (gethash "key" taint))
                                (equal (gethash "effect" other) (gethash "effect" taint))))
           taints))

(defun node-effective-taints (node &key (no-execute t))
  "Return NODE's own taints followed by those its state calls for that it doesn't already carry."
  (let ((own (node-record-taints node)))
    (concatenate 'vector own
                 (remove-if (lambda (taint) (taint-identity-member-p taint own))
                            (node-lifecycle-taints node :no-execute no-execute)))))

(defun spec-tolerates-node-scheduling-p (spec node)
  "Return whether a Pod with SPEC may be placed on NODE, as far as its taints go."
  (let ((tolerations (spec-tolerations spec)))
    (every (lambda (taint)
             (or (equal "PreferNoSchedule" (gethash "effect" taint))
                 (some (lambda (toleration) (toleration-matches-taint-p toleration taint)) tolerations)))
           (node-effective-taints node))))

(defun spec-tolerates-node-execution-p (spec node)
  "Return whether a Pod with SPEC may keep running on NODE: whether it tolerates its NoExecute taints.
A DaemonSet keeps a Pod on a node that has since gained a NoSchedule taint, as upstream's does."
  (let ((tolerations (spec-tolerations spec)))
    (every (lambda (taint)
             (or (not (equal "NoExecute" (gethash "effect" taint)))
                 (some (lambda (toleration) (toleration-matches-taint-p toleration taint)) tolerations)))
           (node-effective-taints node))))

(defun spec-intolerable-prefer-no-schedule-count (spec node)
  "Count NODE's PreferNoSchedule taints a Pod with SPEC doesn't tolerate, as upstream's
TaintToleration score does: only tolerations of that effect, or of none, count."
  (let ((tolerations (remove-if-not (lambda (toleration)
                                      (member (gethash "effect" toleration "") '("" "PreferNoSchedule") :test #'equal))
                                    (spec-tolerations spec))))
    (count-if (lambda (taint)
                (and (equal "PreferNoSchedule" (gethash "effect" taint))
                     (notany (lambda (toleration) (toleration-matches-taint-p toleration taint)) tolerations)))
              (node-effective-taints node))))

;;; A browser node (podster-57fv) runs its Pods where their operator can read everything
;;; they hold, so it takes no Pod that would bring a Secret, the host or privileges with
;;; it. A ServiceAccount token volume is let through: the browser runtime mounts no
;;; volumes, so the token never reaches the browser.

(defun browser-node-p (node)
  "Whether NODE is a browser node."
  (let ((labels (node-record-labels node)))
    (and labels (equal "true" (gethash "gr8s.io/browser" labels)))))

(defun spec-suits-browser-node-p (spec)
  "Whether a Pod with SPEC may run on a browser node: no Secret by volume or environment,
no host path, and no privileges or host namespaces."
  (flet ((secret-env-p (container)
           (or (some (lambda (env) (let ((from (gethash "valueFrom" env)))
                                     (and (hash-table-p from) (gethash "secretKeyRef" from))))
                     (gethash "env" container #()))
               (some (lambda (from) (gethash "secretRef" from)) (gethash "envFrom" container #()))))
         (privileged-p (container)
           (let ((context (gethash "securityContext" container)))
             (and (hash-table-p context) (eq t (gethash "privileged" context))))))
    (let ((containers (concatenate 'list (gethash "initContainers" spec #()) (gethash "containers" spec #()))))
      (not (or (some (lambda (volume)
                       (or (gethash "secret" volume) (gethash "hostPath" volume)
                           (let ((projected (gethash "projected" volume)))
                             (and (hash-table-p projected)
                                  (some (lambda (source) (gethash "secret" source))
                                        (gethash "sources" projected #()))))))
                     (gethash "volumes" spec #()))
               (some #'secret-env-p containers)
               (some #'privileged-p containers)
               (some (lambda (key) (eq t (gethash key spec))) '("hostNetwork" "hostPID" "hostIPC")))))))

(defun pod-node-taints-allow-p (pod node)
  "Return whether NODE's unschedulable flag and taints admit POD to the scheduler, and, for
a browser node, whether POD suits one."
  (let ((spec (gethash "spec" (pod-to-object pod))))
    ;; A cordon is the node.kubernetes.io/unschedulable taint, which a Pod may tolerate.
    (and (spec-tolerates-node-scheduling-p spec node)
         (or (not (browser-node-p node)) (spec-suits-browser-node-p spec)))))

(defun pod-no-execute-toleration-seconds (spec node &optional (taints (node-effective-taints node)))
  "Return how long a Pod with SPEC may stay on NODE, whose taints are TAINTS: NIL forever,
otherwise seconds, 0 for at once."
  (let ((tolerations (spec-tolerations spec)) (seconds nil))
    (loop for taint across taints
          when (equal "NoExecute" (gethash "effect" taint))
            do (let ((matching (remove-if-not (lambda (toleration) (toleration-matches-taint-p toleration taint))
                                              tolerations)))
                 (when (zerop (length matching)) (return-from pod-no-execute-toleration-seconds 0))
                 (loop for toleration across matching
                       for limit = (gethash "tolerationSeconds" toleration)
                       when (integerp limit)
                         do (setf seconds (if seconds (min seconds (max 0 limit)) (max 0 limit))))))
    seconds))

(defun node-has-no-execute-taint-p (node &optional (taints (node-effective-taints node)))
  "Return whether NODE, whose taints are TAINTS, carries any NoExecute taint."
  (declare (ignore node))
  (find "NoExecute" taints :test #'equal :key (lambda (taint) (gethash "effect" taint))))

(defun cluster-disrupted-p (nodes)
  "Whether NODES, the agent-backed ones, look cut off together rather than failing one by one.
Upstream's node lifecycle controller stops evicting from a zone none of whose nodes is ready
(the control plane is the likelier one cut off), and in a cluster of 50 nodes or fewer from
one where more than two nodes and at least 55% of them are not ready. gr8s takes the cluster
as one zone. A one-node cluster whose agent is gone therefore keeps its Pods."
  (let* ((agents (remove-if #'node-record-api-only nodes))
         (down (count-if-not #'node-record-runtime-ready-p agents)))
    (and (plusp down)
         (or (= down (length agents))
             (and (> down 2) (<= (length agents) 50) (>= (/ down (length agents)) 55/100))))))

;;; DRA device taints (KEP-5055)

(defun device-taint-rule-taints (store driver pool device &optional (rules (list-core-resources store "devicetaintrules")))
  "Return the taints DeviceTaintRules put on DRIVER's DEVICE in POOL: those whose deviceSelector's
driver, pool and device, each when set, all name it. RULES saves reading them again per device."
  (loop for rule in rules
        for spec = (gethash "spec" rule (core-object))
        for selector = (gethash "deviceSelector" spec (core-object))
        when (and (hash-table-p (gethash "taint" spec))
                  (loop for (field value) in (list (list "driver" driver) (list "pool" pool) (list "device" device))
                        always (let ((wanted (gethash field selector)))
                                 (or (member wanted '(nil null "") :test #'equal) (equal wanted value)))))
          collect (gethash "taint" spec)))

(defun allocated-device-taints (store driver pool device)
  "Return DEVICE's taints: those its ResourceSlice publishes and those DeviceTaintRules add."
  (append (loop for slice in (list-core-resources store "resourceslices")
                for spec = (gethash "spec" slice (core-object))
                when (and (equal driver (gethash "driver" spec))
                          (equal pool (gethash "name" (gethash "pool" spec (core-object)))))
                  append (let ((entry (find device (gethash "devices" spec #()) :test #'equal
                                            :key (lambda (entry) (gethash "name" entry)))))
                           (and entry (coerce (gethash "taints" entry #()) 'list))))
          (device-taint-rule-taints store driver pool device)))

(defun claim-request-tolerations (claim request)
  "Return the tolerations of CLAIM's REQUEST, a request name or request/subrequest."
  (let* ((slash (position #\/ request))
         (name (if slash (subseq request 0 slash) request))
         (entry (find name (gethash "requests" (gethash "devices" (gethash "spec" claim (core-object)) (core-object)) #())
                      :test #'equal :key (lambda (entry) (gethash "name" entry))))
         (body (cond ((null entry) nil)
                     (slash (find (subseq request (1+ slash)) (gethash "firstAvailable" entry #()) :test #'equal
                                  :key (lambda (sub) (gethash "name" sub))))
                     (t (gethash "exactly" entry)))))
    (if (hash-table-p body) (gethash "tolerations" body #()) #())))

(defun no-execute-toleration-seconds (tolerations taints)
  "Return how long TOLERATIONS let a consumer stay despite TAINTS: NIL forever, otherwise seconds,
0 for at once, as the taint eviction controllers decide."
  (let ((seconds nil))
    (dolist (taint taints seconds)
      (when (equal "NoExecute" (gethash "effect" taint))
        (let ((matching (remove-if-not (lambda (toleration) (toleration-matches-taint-p toleration taint))
                                       (coerce tolerations 'list))))
          (unless matching (return-from no-execute-toleration-seconds 0))
          (dolist (toleration matching)
            (let ((limit (gethash "tolerationSeconds" toleration)))
              (when (integerp limit)
                (setf seconds (if seconds (min seconds (max 0 limit)) (max 0 limit)))))))))))

(defvar *device-taint-rule-evictions* (make-hash-table :test #'equal)
  "How many Pods each DeviceTaintRule, by UID, has had evicted since this controller started.")

(defparameter +device-taint-rule-status-seconds+ 10
  "The shortest time between DeviceTaintRule status updates of one generation, as upstream's.")

(defun device-taint-rule-selects-p (rule driver pool device)
  "Whether RULE's deviceSelector names DRIVER's DEVICE in POOL."
  (let ((selector (gethash "deviceSelector" (gethash "spec" rule (core-object)) (core-object))))
    (loop for (field value) in (list (list "driver" driver) (list "pool" pool) (list "device" device))
          always (let ((wanted (gethash field selector)))
                   (or (member wanted '(nil null "") :test #'equal) (equal wanted value))))))

(defun device-taint-rule-pending (store rule)
  "(values pods namespaces allocated) for RULE: the Pods still to go because a claim they use has
a device RULE selects whose taint, as NoExecute, they don't tolerate; their namespaces; and the
allocated devices RULE selects."
  (let ((pods '()) (namespaces '()) (allocated 0)
        (taint (let ((copy (copy-core-object (gethash "taint" (gethash "spec" rule (core-object)) (core-object)))))
                 (setf (gethash "effect" copy) "NoExecute") copy)))
    (dolist (claim (list-core-resources store "resourceclaims"))
      (let* ((status (gethash "status" claim (core-object)))
             (results (gethash "results" (gethash "devices" (gethash "allocation" status (core-object)) (core-object)) #()))
             (namespace (gethash "namespace" (gethash "metadata" claim))))
        (loop for result across results
              when (device-taint-rule-selects-p rule (gethash "driver" result) (gethash "pool" result) (gethash "device" result))
                do (incf allocated)
                   (when (no-execute-toleration-seconds (claim-request-tolerations claim (gethash "request" result ""))
                                                        (list taint))
                     (loop for consumer across (gethash "reservedFor" status #())
                           when (equal "pods" (gethash "resource" consumer))
                             do (let ((pod (ignore-errors (get-pod store namespace (gethash "name" consumer)))))
                                  (when (and pod (equal (pod-uid pod) (gethash "uid" consumer)) (not (deletion-requested-p pod)))
                                    (pushnew (pod-uid pod) pods :test #'equal)
                                    (pushnew namespace namespaces :test #'equal))))))))
    (values (length pods) (length namespaces) allocated)))

(defun device-taint-rule-published-devices (store rule)
  "How many devices published in ResourceSlices RULE selects."
  (loop for slice in (list-core-resources store "resourceslices")
        for spec = (gethash "spec" slice (core-object))
        sum (loop for entry across (gethash "devices" spec #())
                  count (device-taint-rule-selects-p rule (gethash "driver" spec)
                                                     (gethash "name" (gethash "pool" spec (core-object)))
                                                     (gethash "name" entry)))))

(defun device-taint-rule-condition (store rule)
  "Upstream's EvictionInProgress condition for RULE, without its lastTransitionTime (KEP-5055)."
  (let* ((effect (gethash "effect" (gethash "taint" (gethash "spec" rule (core-object)) (core-object))))
         (evicted (gethash (gethash "uid" (gethash "metadata" rule)) *device-taint-rule-evictions* 0))
         (status "False") (reason "") (message ""))
    (flet ((plural (count one many) (if (= count 1) one (format nil many count))))
      (cond ((equal effect "NoExecute")
             (multiple-value-bind (pods namespaces) (device-taint-rule-pending store rule)
               (cond ((plusp pods)
                      (setf status "True" reason "PodsPendingEviction"
                            message (format nil "~A~A" (plural pods "1 pod needs to be evicted in " "~D pods need to be evicted in ")
                                            (plural namespaces "1 namespace." "~D different namespaces."))))
                     ((plusp evicted) (setf reason "Completed"))
                     (t (setf reason "NotStarted")))))
            ((equal effect "None")
             (multiple-value-bind (pods namespaces allocated) (device-taint-rule-pending store rule)
               (let ((published (device-taint-rule-published-devices store rule)))
                 (setf reason "NoEffect"
                       message (format nil "~A~A~A~Aif the effect was NoExecute. This information will not be updated again. Recreate the DeviceTaintRule to trigger an update."
                                       (plural published "1 published device selected. " "~D published devices selected. ")
                                       (plural allocated "1 allocated device selected. " "~D allocated devices selected. ")
                                       (plural pods "1 pod would be evicted in " "~D pods would be evicted in ")
                                       (plural namespaces "1 namespace " "~D different namespaces "))))))
            (t (setf reason "OtherEffect" message "Eviction only happens for the NoExecute effect.")))
      (when (plusp evicted)
        (setf message (format nil "~A~:[~; ~]~A evicted since starting the controller."
                              message (plusp (length message)) (plural evicted "1 pod" "~D pods")))))
    (core-object "type" "EvictionInProgress" "status" status "reason" reason "message" message
                 "observedGeneration" (gethash "generation" (gethash "metadata" rule) 1))))

(defun reconcile-device-taint-rule-statuses (store &optional (now (funcall *pod-deletion-clock*)))
  "Keep each DeviceTaintRule's EvictionInProgress condition as upstream's device taint eviction
controller does: recomputed when the rule's generation changes or ten seconds have passed, and
written only when it differs. A None rule is described once and left."
  (dolist (rule (list-core-resources store "devicetaintrules"))
    (let* ((name (gethash "name" (gethash "metadata" rule)))
           (generation (gethash "generation" (gethash "metadata" rule) 1))
           (existing (find "EvictionInProgress" (gethash "conditions" (gethash "status" rule (core-object)) #())
                           :test #'equal :key (lambda (condition) (gethash "type" condition))))
           (since (and existing (ignore-errors (- now (pod-deletion-time (gethash "lastTransitionTime" existing)))))))
      (unless (and existing (eql generation (gethash "observedGeneration" existing))
                   (or (equal "NoEffect" (gethash "reason" existing))
                       (and since (< since +device-taint-rule-status-seconds+))))
        (let ((condition (device-taint-rule-condition store rule)))
          (unless (and existing (loop for key in '("status" "reason" "message" "observedGeneration")
                                      always (equal (gethash key condition) (gethash key existing))))
            (setf (gethash "lastTransitionTime" condition) (current-timestamp))
            (handler-case
                (let ((*typed-api-status-write* t))
                  (update-core-resource store "devicetaintrules" nil name
                                        (lambda (current)
                                          (let ((status (or (gethash "status" current) (core-object))))
                                            (setf (gethash "conditions" status)
                                                  (concatenate 'vector
                                                               (remove "EvictionInProgress" (gethash "conditions" status #())
                                                                       :test #'equal :key (lambda (c) (gethash "type" c)))
                                                               (vector condition))
                                                  (gethash "status" current) status))
                                          current)))
              (kubernetes-error (condition)
                (unless (member (kubernetes-error-status-code condition) '(404 409)) (error condition))))))))))

(defvar *device-taint-timers* (make-hash-table :test #'equal)
  "When a NoExecute device taint was first noticed against a claim's device, for taints that carry
no timeAdded.")

(defun reconcile-device-taint-evictions (reconciler &optional (now (funcall *pod-deletion-clock*)))
  "Evict the Pods using an allocated device a NoExecute taint they don't tolerate covers, as upstream's
device taint eviction controller does (KEP-5055): at once, or once a toleration's tolerationSeconds
have passed since the taint was added."
  (let ((store (reconciler-store reconciler)) (live nil))
    (dolist (claim (list-core-resources store "resourceclaims"))
      (let* ((status (gethash "status" claim (core-object)))
             (results (gethash "results" (gethash "devices" (gethash "allocation" status (core-object)) (core-object)) #()))
             (namespace (gethash "namespace" (gethash "metadata" claim))))
        (loop for result across results
              for taints = (allocated-device-taints store (gethash "driver" result) (gethash "pool" result)
                                                    (gethash "device" result))
              for seconds = (no-execute-toleration-seconds
                             (claim-request-tolerations claim (gethash "request" result "")) taints)
              when seconds
                do (let* ((key (list (gethash "uid" (gethash "metadata" claim)) (gethash "driver" result)
                                     (gethash "pool" result) (gethash "device" result)))
                          (added (loop for taint in taints
                                       for stamp = (and (equal "NoExecute" (gethash "effect" taint))
                                                        (ignore-errors (pod-deletion-time (gethash "timeAdded" taint))))
                                       when stamp minimize stamp))
                          (noticed (or added (gethash key *device-taint-timers*)
                                       (setf (gethash key *device-taint-timers*) now))))
                     (push key live)
                     (when (>= now (+ noticed seconds))
                       (loop for consumer across (gethash "reservedFor" status #())
                             when (equal "pods" (gethash "resource" consumer))
                               do (let ((pod (ignore-errors (get-pod store namespace (gethash "name" consumer)))))
                                    (when (and pod (equal (pod-uid pod) (gethash "uid" consumer))
                                               (not (deletion-requested-p pod)))
                                      (handler-case
                                          (progn
                                            (record-pod-disruption-target
                                             store pod "DeletionByDeviceTaintManager"
                                             "Device Taint manager: deleting due to NoExecute taint")
                                            ;; Each NoExecute rule selecting the device counts the eviction.
                                            (dolist (rule (list-core-resources store "devicetaintrules"))
                                              (when (and (equal "NoExecute" (gethash "effect" (gethash "taint" (gethash "spec" rule (core-object)) (core-object))))
                                                         (device-taint-rule-selects-p rule (gethash "driver" result) (gethash "pool" result)
                                                                                      (gethash "device" result)))
                                                (incf (gethash (gethash "uid" (gethash "metadata" rule)) *device-taint-rule-evictions* 0))))
                                            (delete-controller-pod reconciler namespace (pod-name pod)
                                                                   "device-taint-eviction-controller"
                                                                   :uid (pod-uid pod)))
                                        (kubernetes-error (condition)
                                          (unless (member (kubernetes-error-status-code condition) '(404 409))
                                            (error condition))))))))))))
    (loop for key in (loop for key being the hash-keys of *device-taint-timers* collect key)
          unless (member key live :test #'equal) do (remhash key *device-taint-timers*))
    (reconcile-device-taint-rule-statuses store now)))

(defun record-pod-event (store pod type reason message &key (key reason) (component "gr8s") (repeat-seconds 60))
  "Publish an Event about POD, as a controller's recorder does; repeats of REASON and KEY count
up, at most once every REPEAT-SECONDS. Call without STORE's lock. A failure is only logged: an
Event must never stop the controller reporting it."
  (handler-case
      (let* ((digest (string-downcase
                      (subseq (octets-to-hex (ironclad:digest-sequence
                                              :sha256 (trivial-utf-8:string-to-utf-8-bytes
                                                       (format nil "~A/~A/~A" (pod-uid pod) reason key))))
                              0 16)))
             (prefix (string-right-trim ".-" (subseq (pod-name pod) 0 (min 236 (length (pod-name pod))))))
             (name (format nil "~A.~A" prefix digest))
             (now (current-timestamp))
             (text (subseq message 0 (min 1024 (length message)))))
        (handler-case
            (create-core-resource store "events"
              (core-object "apiVersion" "v1" "kind" "Event" "metadata" (core-object "name" name)
                           "involvedObject" (core-object "apiVersion" "v1" "kind" "Pod" "namespace" (pod-namespace pod)
                                                         "name" (pod-name pod) "uid" (pod-uid pod))
                           "reason" reason "message" text "type" type "count" 1
                           "firstTimestamp" now "lastTimestamp" now
                           "source" (core-object "component" component) "reportingComponent" component)
              (pod-namespace pod))
          (kubernetes-error (condition)
            (unless (= 409 (kubernetes-error-status-code condition)) (error condition))
            (update-core-resource store "events" (pod-namespace pod) name
              (lambda (old)
                (let ((last (ignore-errors (pod-deletion-time (gethash "lastTimestamp" old)))))
                  (when (or (null last) (>= (- (pod-deletion-time now) last) repeat-seconds))
                    (setf (gethash "count" old) (1+ (gethash "count" old 1))
                          (gethash "lastTimestamp" old) now
                          (gethash "message" old) text)))
                old)))))
    (error (condition)
      (format *error-output* "gr8s ~A Event publication failed: ~A~%" component condition))))

(defun reconcile-node-taint-evictions (reconciler &optional (now (funcall *pod-deletion-clock*)))
  "Evict Pods that NoExecute taints no longer allow, forgetting timers of Pods they no longer affect."
  (let* ((store (reconciler-store reconciler))
         (timers (reconciler-taint-timers reconciler))
         (live nil))
    (let* ((nodes (with-store-lock (store)
                    (loop for node being the hash-values of (pod-store-nodes store) collect node)))
           (no-execute (not (cluster-disrupted-p nodes)))
           (taints (make-hash-table :test #'equal)))
      (dolist (node nodes)
        (setf (gethash (node-record-name node) taints) (node-effective-taints node :no-execute no-execute)))
    (dolist (pod (list-pods store))
      (let* ((node (and (pod-node-name pod) (with-store-lock (store) (get-node-unlocked store (pod-node-name pod)))))
             (node-taints (and node (or (gethash (node-record-name node) taints) (node-effective-taints node :no-execute no-execute)))))
        (when (and node (node-has-no-execute-taint-p node node-taints) (not (deletion-requested-p pod))
                   (not (member (with-store-lock (store) (gethash (pod-uid pod) (pod-store-pod-observed-phases store)))
                                '("Succeeded" "Failed") :test #'equal)))
          (let ((seconds (pod-no-execute-toleration-seconds (gethash "spec" (pod-to-object pod)) node node-taints)))
            (when seconds
              (let ((noticed (or (gethash (pod-uid pod) timers) (setf (gethash (pod-uid pod) timers) now))))
                (push (pod-uid pod) live)
                (when (>= now (+ noticed seconds))
                  (handler-case
                      (progn
                        ;; As upstream's taint eviction controller (KEP-3329).
                        (record-pod-disruption-target (reconciler-store reconciler) pod "DeletionByTaintManager"
                                                      "Taint manager: deleting due to NoExecute taint")
                        (record-pod-event store pod "Normal" "TaintManagerEviction"
                                          (format nil "Marking for deletion Pod ~A/~A" (pod-namespace pod) (pod-name pod))
                                          :component "taint-eviction-controller")
                        (delete-controller-pod reconciler (pod-namespace pod) (pod-name pod) "node-lifecycle-controller" :uid (pod-uid pod)))
                    (kubernetes-error (condition)
                      (unless (member (kubernetes-error-status-code condition) '(404 409))
                        (error condition))))))))))))
    (loop for uid in (loop for uid being the hash-keys of timers collect uid)
          unless (member uid live :test #'equal)
            do (remhash uid timers)
               ;; A Pod still there whose taints no longer evict it has its deletion cancelled.
               (let ((pod (find uid (list-pods store) :key #'pod-uid :test #'equal)))
                 (when (and pod (not (deletion-requested-p pod)))
                   (record-pod-event store pod "Normal" "TaintManagerEviction"
                                     (format nil "Cancelling deletion of Pod ~A/~A" (pod-namespace pod) (pod-name pod))
                                     :key "cancel" :component "taint-eviction-controller"))))))

(defun create-node-response (store)
  "Register a Node through the API. No agent stands behind it, so it can never run a Pod."
  (let* ((input (require-object (core-resource-request-object "Node") "Node"))
         (metadata (require-object (gethash "metadata" input) "metadata"))
         (spec (let ((value (gethash "spec" input))) (if (hash-table-p value) value (core-object))))
         (name (gethash "name" metadata))
         (status (gethash "status" input)))
    (unless (equal "Node" (gethash "kind" input "Node")) (core-resource-error 400 "BadRequest" "Expected v1 Node"))
    (unless (dns-subdomain-p name) (core-resource-error 422 "Invalid" "metadata.name must be a DNS subdomain"))
    (validate-core-metadata (core-object "name" "node"
                                         "labels" (or (gethash "labels" metadata) (core-object))
                                         "annotations" (or (gethash "annotations" metadata) (core-object)))
                            nil nil)
    (let ((taints (validate-node-taints spec))
          (node (make-node-record
                 :id (generate-uid) :name name :pod-cidr "" :api-only t :creation-timestamp (current-timestamp)
                 :labels (and (hash-table-p (gethash "labels" metadata)) (copy-core-object (gethash "labels" metadata)))
                 :annotations (and (hash-table-p (gethash "annotations" metadata)) (copy-core-object (gethash "annotations" metadata)))
                 :unschedulable (eq t (gethash "unschedulable" spec))
                 :provider-id (node-write-provider-id spec)
                 :api-status (and (hash-table-p status) (copy-core-object status)))))
      (setf (node-record-taints node) taints)
      (if (core-resource-dry-run-p)
          (json-response (node-api-object node) 201)
          (json-response
           (node-api-object
            (with-store-lock (store)
              (when (get-node-unlocked store name)
                (core-resource-error 409 "AlreadyExists" "nodes ~S already exists" name))
              (publish-node-change-unlocked store nil node)
              (setf (gethash name (pod-store-nodes store)) node)
              (note-node-desired-change store node)
              node))
           201)))))

(defun revoke-deleted-agent-nodes (store nodes)
  "Before NODES are deleted, revoke the certificates of those an agent registered,
   so the agent can neither keep nor reopen a session, nor re-register the Node.
   Revocation comes first: if the deletion then fails, the node is merely shut
   out until a retried delete removes it. Called without the store lock: in HA a
   revocation is its own consensus write."
  (dolist (node nodes)
    (unless (node-record-api-only node)
      (revoke-node-certificates store (node-record-name node)))))

(defun delete-node-response (store name)
  "Delete a Node. One an agent registered has its certificates revoked first, and
   its session is closed by the node server's monitor once the Node is gone; Pods
   bound to it are then removed by Pod garbage collection, as upstream does. Its
   Pod CIDR is free once the record is: allocation takes the first block no Node
   holds."
  (let ((node (get-node store name)))
    (unless (core-resource-dry-run-p)
      (revoke-deleted-agent-nodes store (list node))
      (with-store-lock (store)
        (let ((current (gethash name (pod-store-nodes store))))
          (when (and current (equal (node-record-id current) (node-record-id node)))
            (remove-node-unlocked store current)))))
    (json-response (node-api-object node))))
