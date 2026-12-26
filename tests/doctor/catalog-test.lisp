(require :asdf)
(load (merge-pathnames "load.lisp" *load-truename*))
(in-package #:gr8s-diagnose)
(assert (= 153 (length (catalog-entries))))
;; Every check must hold given its full evidence, and fail with any premise missing.
(dolist (entry (catalog-entries))
  (destructuring-bind (id kind premises summary step) entry
    (declare (ignore summary step))
    (labels ((evidence (premise)
               ;; Observations that satisfy one premise term.
               (let ((path (svref premise 1)))
                 (ecase (intern (symbol-name (svref premise 0)) :keyword)
                   (:has (list (list 'observed "location" path (svref premise 2))))
                   (:below (list (list 'observed "location" path 1)
                                 (list 'observed "location" (svref premise 2) 2)))
                   (:positive (list (list 'observed "location" path 1)))
                   (:at_least (list (list 'observed "location" path (svref premise 2))))
                   (:nonempty (list (list 'observed "location" path (vector 'count 1))))
                   (:empty (list (list 'observed "location" path (vector 'count 0))))
                   ;; Satisfied by what is absent: it needs no observation.
                   (:unless nil))))
             (answers (premises &optional (actual-kind kind))
               (prove (cons (list 'kind actual-kind) (mapcan #'evidence premises))
                      `((finding ,id ?location ? ?)) '?location)))
      (assert (equal '("location") (answers premises)))
      (assert (null (answers premises "UnrelatedKind")))
      ;; Each premise is needed -- but an UNLESS holds without evidence, so dropping one
      ;; changes nothing; observing what it excludes must block the finding instead.
      (loop for premise in premises for i from 0
            do (if (string-equal (symbol-name (svref premise 0)) "UNLESS")
                   (assert (null (prove (cons (list 'kind kind)
                                              (append (mapcan #'evidence premises) (evidence (svref premise 1))))
                                        `((finding ,id ?location ? ?)) '?location)))
                   (assert (null (answers (loop for p in premises for j from 0 unless (= i j) collect p)))))))))
;; A counter that was not observed is unknown, and an equal one is not below.
(flet ((deficit (ready wanted)
         (prove (append '((kind "Deployment"))
                        (when ready `((observed "object" "status.readyReplicas" ,ready)))
                        (when wanted `((observed "object" "spec.replicas" ,wanted))))
                '((finding "deployment-ready-deficit" ?location ? ?)) '?location)))
  (assert (deficit 1 3))
  (assert (null (deficit 3 3)))
  (assert (null (deficit nil 3)))
  (assert (null (deficit 1 nil))))
(assert (equal '("c") (prove '((kind "Pod") (observed "c" "container.restartCount" 5))
                             '((finding "container-restarts-five" ?location ? ?)) '?location)))
(assert (null (prove '((kind "Pod") (observed "c" "container.restartCount" 4))
                     '((finding "container-restarts-five" ?location ? ?)) '?location)))
;; Facts last for one question only.
(assert (null (prove nil '((observed ?location ?path ?value)) '?path)))
(assert (null (prove nil '((kind ?kind)) '?kind)))
;; Exercise API JSON -> facts -> rules -> English, including container isolation.
(let ((target (com.inuoe.jzon:parse
 "{\"kind\":\"Pod\",\"metadata\":{\"name\":\"web\"},\"status\":{\"containerStatuses\":[{\"name\":\"api\",\"state\":{\"waiting\":{\"reason\":\"CrashLoopBackOff\"}}}]}}")))
  (let ((findings (catalog-findings target "Pod" "e1")))
    (assert (find "waiting-CrashLoopBackOff" findings :test #'equal :key (lambda (f) (gethash "code" f))))))
(assert (null (catalog-findings (object "kind" "Pod") "Pod" "e1")))
(assert (null (catalog-findings (object "kind" "Event" "reason" "FailedMount" "type" "Normal") "Event" "e1")))
(format t "153 catalog rules: positive, missing-premise, wrong-kind and collector checks passed.~%")
;; Exercise every catalog premise through its actual API field projection.
(defun fixture-for-rule (kind premises)
  (let ((resource (object "kind" kind "metadata" (object "name" "fixture")))
        (conditions (make-hash-table :test #'equal))
        (container (object "name" "api" "state" (object))))
    (labels ((put-path (path value)
               (let ((cursor resource))
                 (dolist (part (butlast path))
                   (setf cursor (or (gethash part cursor)
                                    (setf (gethash part cursor) (object)))))
                 (setf (gethash (car (last path)) cursor) value))))
      (dolist (premise (remove "UNLESS" premises :test #'string-equal :key (lambda (p) (symbol-name (svref p 0)))))
        (let* ((operator (intern (symbol-name (svref premise 0)) :keyword))
               (path (svref premise 1))
               ;; The rule file writes JSON booleans as the atoms true and false.
               (value (and (eq operator :has) (case (svref premise 2) (true t) (false :false) (t (svref premise 2))))))
          (cond
            ((eq operator :below)
             (put-path (uiop:split-string path :separator ".") 1)
             (put-path (uiop:split-string (svref premise 2) :separator ".") 2))
            ((equal path "container.restartCount")
             (put-path '("status" "containerStatuses")
                       (vector (object "name" "api" "restartCount" (if (eq operator :at_least) (svref premise 2) 1)))))
            ((eq operator :positive) (put-path (uiop:split-string path :separator ".") 1))
            ((eq operator :empty) (put-path (uiop:split-string path :separator ".") #()))
            ((eq operator :nonempty)
             (put-path (uiop:split-string path :separator ".") (vector (object "name" "gate"))))
            ((equal path "derived.all-endpoints-unready")
             (put-path '("endpoints") (vector (object "conditions" (object "ready" nil)))))
            ((equal path "derived.deleting-with-finalizers")
             (put-path '("metadata" "deletionTimestamp") "2026-01-01T00:00:00Z")
             (put-path '("metadata" "finalizers") #("example/finalizer")))
            ((equal path "derived.secret-env")
             (put-path '("spec" "containers")
                       (vector (object "name" "api" "env"
                                       (vector (object "name" "TOKEN" "valueFrom"
                                                       (object "secretKeyRef" (object "name" "s" "key" "k"))))))))
            ((equal path "derived.current-container-error")
             (put-path '("status" "containerStatuses")
                       (vector (object "name" "api" "state" (object "terminated" (object "reason" "Error"))))))
            ((or (uiop:string-prefix-p "container.securityContext." path) (equal path "container.imagePullPolicy"))
             (let ((config (if (equal path "container.imagePullPolicy")
                               (object "name" "api" "imagePullPolicy" value)
                               (object "name" "api" "securityContext"
                                       (object (subseq path 26) (if (eq value :false) nil value))))))
               (put-path '("spec" "containers") (vector config))))
            ((or (uiop:string-prefix-p "condition." path)
                 (uiop:string-prefix-p "condition-reason." path))
             (let* ((reason (uiop:string-prefix-p "condition-reason." path))
                    (type (subseq path (if reason 17 10)))
                    (condition (or (gethash type conditions)
                                   (setf (gethash type conditions) (object "type" type)))))
               (setf (gethash (if reason "reason" "status") condition) value)))
            ;; Stated at each container, read from the Pod.
            ((equal path "pod.phase") (put-path '("status" "phase") value))
            ((equal path "container.state")
             (setf (gethash value (gethash "state" container)) (object))
             (put-path '("status" "containerStatuses") (vector container)))
            ((uiop:string-prefix-p "container." path)
             (destructuring-bind (prefix state property) (uiop:split-string path :separator ".")
               (declare (ignore prefix))
               (let* ((previous (equal state "last-terminated"))
                      (slot (if previous "lastState" "state"))
                      (states (or (gethash slot container)
                                  (setf (gethash slot container) (object)))))
                 (when previous (setf state "terminated"))
                 (unless (gethash state states) (setf (gethash state states) (object)))
                 (setf (gethash property (gethash state states)) value)))
             (put-path '("status" "containerStatuses") (vector container)))
            ((equal path "taint.key")
             (put-path '("spec" "taints") (vector (object "key" value "effect" "NoSchedule"))))
            (t (put-path (uiop:split-string path :separator ".") value)))))
      (when (plusp (hash-table-count conditions))
        (put-path '("status" "conditions")
                  (coerce (loop for c being the hash-values of conditions collect c) 'vector))))
    resource))
(dolist (entry (catalog-entries))
  (destructuring-bind (id kind premises &rest rest) entry
    (declare (ignore rest))
    (let* ((fixture (fixture-for-rule kind premises))
           (roundtrip (com.inuoe.jzon:parse (com.inuoe.jzon:stringify fixture)))
           (findings (catalog-findings roundtrip kind "e42")))
      (assert (find id findings :test #'equal :key (lambda (f) (gethash "code" f))))
      (dolist (finding findings) (assert (equalp #("e42") (gethash "evidence" finding)))))))
(assert (= 153 (length (remove-duplicates (mapcar #'first (catalog-entries)) :test #'equal))))
(format t "All 153 rules also passed JSON-to-English collector fixtures.~%")
;; A response from another namespace must not be attributed to our target.
(assert (handler-case
            (progn (diagnose-resource "Deployment" "web" "prod"
                     (lambda (&rest ignored)
                       (declare (ignore ignored))
                       (values (object "metadata" (object "name" "web" "namespace" "other" "uid" "u")) :present))) nil)
          (error () t)))
(let* ((resource (com.inuoe.jzon:parse "{\"metadata\":{\"name\":\"web\"},\"status\":{\"initContainerStatuses\":[{\"name\":\"init\",\"lastState\":{\"terminated\":{\"reason\":\"OOMKilled\"}}}]}}"))
       (findings (catalog-findings resource "Pod" "e1")))
  (assert (find "previous-OOMKilled" findings :test #'equal :key (lambda (f) (gethash "code" f)))))
(let ((resource (com.inuoe.jzon:parse "{\"metadata\":{\"name\":\"web\",\"namespace\":\"prod\",\"uid\":\"u1\",\"resourceVersion\":\"1\"},\"status\":{\"conditions\":[{\"type\":\"Available\",\"status\":\"False\"}]}}")))
  (let ((report (diagnose-resource "Deployment" "web" "prod"
                  (lambda (&rest args) (declare (ignore args)) (values resource :present)))))
    (assert (equal "Deployment/prod/web" (gethash "target" report)))
    (assert (equal "findings" (gethash "status" report)))))
(dolist (state '(:unknown :absent))
  (let ((report (diagnose-resource "Node" "node1" "default"
                  (lambda (&rest args) (declare (ignore args)) (values nil state)))))
    (assert (equal "incomplete" (gethash "status" report)))
    (assert (zerop (length (gethash "findings" report))))))
(let ((count 0))
  (let ((report (diagnose-resource "Node" "node1" "default"
                  (lambda (&rest args)
                    (declare (ignore args))
                    (values (object "metadata" (object "name" "node1" "uid" "u1"
                                                       "resourceVersion" (incf count))
                                    "spec" (object "unschedulable" t)) :present)))))
    (assert (equal "incomplete" (gethash "status" report)))
    (assert (zerop (length (gethash "findings" report))))))
;; Both init and ephemeral statuses use distinct locations and retain evidence.
(loop for (section words) in '(("initContainerStatuses" "Init container \"worker\" in Pod web")
                               ("ephemeralContainerStatuses" "Ephemeral container \"worker\" in Pod web"))
      do
  (let* ((resource (object "metadata" (object "name" "web")
                           "status" (object section (vector (object "name" "worker" "state"
                             (object "waiting" (object "reason" "CrashLoopBackOff")))))))
         (findings (catalog-findings resource "Pod" "e1")))
    (assert (= 1 (length findings)))
    (assert (search words (gethash "summary" (first findings))))))
(format t "Namespace, unknown/replaced resources, init and ephemeral integrations passed.~%")
;; podster-191: a finished Pod is not ready by design, so readiness findings are for
;; Pods still meant to run; a failed one has findings of its own.
(flet ((codes (phase)
         (map 'list (lambda (f) (gethash "code" f))
              (catalog-findings (object "metadata" (object "name" "job-x")
                                        "status" (object "phase" phase
                                                         "conditions" (vector (object "type" "Ready" "status" "False")
                                                                              (object "type" "ContainersReady" "status" "False")
                                                                              (object "type" "PodReadyToStartContainers" "status" "False"))))
                                "Pod" "u1"))))
  (assert (member "pod-Ready-False" (codes "Running") :test #'equal))
  (assert (member "pod-ContainersReady-False" (codes "Running") :test #'equal))
  (assert (member "pod-PodReadyToStartContainers-False" (codes "Pending") :test #'equal))
  ;; podster-s6x0: a finished Pod's sandbox is gone, so its PodReadyToStartContainers is
  ;; False too (KEP-3085); that isn't a sandbox that failed to start.
  (dolist (finished '("Succeeded" "Failed"))
    (assert (not (member "pod-Ready-False" (codes finished) :test #'equal)))
    (assert (not (member "pod-ContainersReady-False" (codes finished) :test #'equal)))
    (assert (not (member "pod-PodReadyToStartContainers-False" (codes finished) :test #'equal)))))
(format t "Finished Pods are not reported not ready or without a sandbox.~%")

;; A Secret mounted as a file, or an env var from a ConfigMap, isn't flagged; envFrom a Secret is.
(flet ((codes (json) (mapcar (lambda (f) (gethash "code" f))
                             (catalog-findings (com.inuoe.jzon:parse json) "Pod" "e7"))))
  (assert (not (member "container-secret-env"
                       (codes "{\"kind\":\"Pod\",\"metadata\":{\"name\":\"p\"},\"spec\":{\"containers\":[{\"name\":\"a\",\"env\":[{\"name\":\"X\",\"valueFrom\":{\"configMapKeyRef\":{\"name\":\"c\",\"key\":\"k\"}}}],\"volumeMounts\":[{\"name\":\"s\",\"mountPath\":\"/s\"}]}],\"volumes\":[{\"name\":\"s\",\"secret\":{\"secretName\":\"s\"}}]}}")
                       :test #'equal)))
  (assert (member "container-secret-env"
                  (codes "{\"kind\":\"Pod\",\"metadata\":{\"name\":\"p\"},\"spec\":{\"containers\":[{\"name\":\"a\",\"envFrom\":[{\"secretRef\":{\"name\":\"s\"}}]}]}}")
                  :test #'equal)))
(format t "Secrets as env vars are flagged; Secret volumes are not.~%")

;; refines/2 and leads_to/2 are asked with the cause unbound, so a clause that picks its
;; cause with memberchk/2 yields only the first and the rest explain nothing.
(flet ((causes (predicate what) (known (list predicate '?why what) '?why)))
  (assert (subsetp '("pod-node-gone" "pod-browser-node-gone") (causes 'refines "pod-Ready-False") :test #'equal))
  (assert (subsetp '("pod-evicted-leftover" "pod-evicted-pressure") (causes 'refines "pod-Evicted") :test #'equal))
  (assert (subsetp '("missing-resource" "missing-key") (causes 'leads_to "event-Failed") :test #'equal))
  (assert (subsetp '("pvc-Pending" "pvc-Lost") (causes 'leads_to "event-FailedMount") :test #'equal)))
(format t "Explanation rules enumerate every cause.~%")

;; Every rule file is consulted into one database, so a helper that two files define
;; with the same name and arity is one predicate, the clauses of both answering for
;; each. policy.pl's selector matching once took scheduling.pl's satisfied/2 that way and
;; matched every Pod. A predicate meant to be extended in several files is listed here.
(let ((shared '("asks/1" "evidence/3" "log_explanation/3"))
      (owners (make-hash-table :test #'equal)))
  (dolist (name '("catalog" "references" "pods" "scheduling" "applications" "logs" "pulls"
                  "access" "relations" "policy" "explanation" "impact"))
    (let ((database (ag-prolog:make-database :unknown :fail))
          (*package* (find-package '#:gr8s-diagnose)))
      (ag-prolog/syntax:consult database
                                 (uiop:read-file-string
                                  (merge-pathnames (format nil "../../src/diagnostics/rules/~A.pl" name) *load-truename*)))
      (dolist (indicator (ag-prolog:query database '((current_predicate ?p)) '?p))
        (push name (gethash (format nil "~(~A~)/~D" (svref indicator 1) (svref indicator 2)) owners)))))
  (let ((clashes (loop for indicator being the hash-keys of owners using (hash-value files)
                       when (and (rest files) (not (member indicator shared :test #'equal)))
                         collect (format nil "~A in ~{~A~^, ~}" indicator (reverse files)))))
    (assert (null clashes) () "Rule files define the same predicate: ~{~A~^; ~}" clashes)))
(format t "No two rule files define one predicate unless it is meant to be shared.~%")
