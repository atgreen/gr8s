;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Verify real reservations, capacity/mode admission and Retain protection;
;;;; native filesystem tests separately prove the CRI paths contain actual data.

(in-package #:gr8s/tests)
(def-suite storage-apis :in gr8s)
(in-suite storage-apis)

(defun storage-test-volume (name path &key (capacity "2Gi") (class "") (modes #("ReadWriteOnce")))
  "Build a static hostPath PV whose directory is explicitly managed by its owner."
  (gr8s.resources::core-object "apiVersion" "v1" "kind" "PersistentVolume" "metadata" (gr8s.resources::core-object "name" name)
                     "spec" (gr8s.resources::core-object "capacity" (gr8s.resources::core-object "storage" capacity)
                                               "accessModes" modes "storageClassName" class
                                               "persistentVolumeReclaimPolicy" "Retain"
                                               "hostPath" (gr8s.resources::core-object "path" (namestring path) "type" "DirectoryOrCreate"))))

(defun storage-test-claim (name &key (capacity "1Gi") (class "") (modes #("ReadWriteOnce")))
  "Build a filesystem PVC with explicit opt-out from default StorageClass assignment."
  (gr8s.resources::core-object "apiVersion" "v1" "kind" "PersistentVolumeClaim" "metadata" (gr8s.resources::core-object "name" name)
                     "spec" (gr8s.resources::core-object "resources" (gr8s.resources::core-object "requests" (gr8s.resources::core-object "storage" capacity))
                                               "accessModes" modes "storageClassName" class)))

(defun storage-test-pod (name claim &optional node)
  "Create a runtime-valid Pod referencing exactly one claim."
  (let* ((object (com.inuoe.jzon:parse *valid-pod-json*)) (spec (gethash "spec" object))
         (container (aref (gethash "containers" spec) 0)))
    (setf (gethash "name" (gethash "metadata" object)) name
          (gethash "volumes" spec) (vector (gr8s.resources::core-object "name" "data" "persistentVolumeClaim" (gr8s.resources::core-object "claimName" claim)))
          (gethash "volumeMounts" container) (vector (gr8s.resources::core-object "name" "data" "mountPath" "/data")))
    (when node (setf (gethash "nodeName" spec) node))
    (parse-pod object)))

(defun storage-phase (store resource namespace name)
  "Read the server's actual persisted storage phase."
  (gethash "phase" (gethash "status" (gr8s.resources::get-core-resource store resource namespace name))))

(test storage-quantities-compare-exactly-and-invalid-capacities-fail
  (is (= 1073741824 (gr8s.resources::storage-quantity "1Gi" "test")))
  (is (= 1500000000 (gr8s.resources::storage-quantity "1.5G" "test")))
  (is (= 1/1000 (gr8s.resources::storage-quantity "1m" "test")))
  (is (= 1000 (gr8s.resources::storage-quantity "1e3" "test")))
  (dolist (bad '("0" "-1Gi" "1Bad" "1e99999" "NaN" "1.2.3" nil))
    (signals kubernetes-error (gr8s.resources::storage-quantity bad "test"))))

(test static-volume-binding-is-two-sided-exclusive-and-survives-restart
  (with-temporary-store (store path)
    (gr8s.resources::create-core-resource store "persistentvolumes" (storage-test-volume "large" (merge-pathnames "large/" path) :capacity "4Gi") nil)
    (gr8s.resources::create-core-resource store "persistentvolumes" (storage-test-volume "small" (merge-pathnames "small/" path)) nil)
    (let* ((claim (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "first") "default"))
           (uid (gethash "uid" (gethash "metadata" claim))))
      (is (equal "Pending" (storage-phase store "persistentvolumeclaims" "default" "first")))
      (is-true (gr8s.resources::reconcile-storage-bindings store))
      (let* ((loaded (open-store path))
             (bound (gr8s.resources::get-core-resource loaded "persistentvolumeclaims" "default" "first"))
             (volume (gr8s.resources::get-core-resource loaded "persistentvolumes" nil "small")))
        (is (equal "small" (gethash "volumeName" (gethash "spec" bound))))
        (is (equal "Bound" (storage-phase loaded "persistentvolumeclaims" "default" "first")))
        (is (equal uid (gethash "uid" (gethash "claimRef" (gethash "spec" volume)))))
        (is (equal "2Gi" (gethash "storage" (gethash "capacity" (gethash "status" bound)))))))
    (let ((revision (gr8s.store::pod-store-resource-revision store)))
      (is-false (gr8s.resources::reconcile-storage-bindings store))
      (is (= revision (gr8s.store::pod-store-resource-revision store))))
    (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "second") "default")
    (gr8s.resources::reconcile-storage-bindings store)
    (is (equal "large" (gethash "volumeName" (gethash "spec" (gr8s.resources::get-core-resource store "persistentvolumeclaims" "default" "second")))))))

(test capacity-class-and-access-modes-cannot-be-invented-by-the-binder
  (with-temporary-store (store path)
    (gr8s.resources::create-core-resource store "persistentvolumes" (storage-test-volume "provided" (merge-pathnames "provided/" path)) nil)
    (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "too-large" :capacity "3Gi") "default")
    (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "wrong-class" :class "other") "default")
    (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "wrong-mode" :modes #("ReadWriteMany")) "default")
    (gr8s.resources::reconcile-storage-bindings store)
    (dolist (name '("too-large" "wrong-class" "wrong-mode"))
      (is (equal "Pending" (storage-phase store "persistentvolumeclaims" "default" name))))
    (is (equal "Available" (storage-phase store "persistentvolumes" nil "provided"))))
  (with-temporary-store (store path)
    (let ((volume (storage-test-volume "missing" (merge-pathnames "missing/" path))))
      (remhash "hostPath" (gethash "spec" volume))
      (setf (gethash "csi" (gethash "spec" volume)) (gr8s.resources::core-object "driver" "example.test" "volumeHandle" "provided-by-admin"))
      (gr8s.resources::create-core-resource store "persistentvolumes" volume nil))
    (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "waiting") "default")
    (gr8s.resources::reconcile-storage-bindings store)
    (is (equal "Bound" (storage-phase store "persistentvolumeclaims" "default" "waiting")))))

;; KEP-3751: the binder matches volumeAttributesClassName as upstream's checkVolumeAttributesClassMatch.
(test static-binding-honours-the-volume-attributes-class
  (with-temporary-store (store path)
    (flet ((with-vac (object vac)
             (when vac (setf (gethash "volumeAttributesClassName" (gethash "spec" object)) vac))
             object))
      (gr8s.resources::create-core-resource store "persistentvolumes"
                                            (with-vac (storage-test-volume "gold-volume" (merge-pathnames "gold/" path)) "gold") nil)
      (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "plain") "default")
      (gr8s.resources::create-core-resource store "persistentvolumeclaims" (with-vac (storage-test-claim "silver") "silver") "default")
      (gr8s.resources::reconcile-storage-bindings store)
      ;; Neither a claim without a class nor one of another class takes the gold volume.
      (is (equal "Pending" (storage-phase store "persistentvolumeclaims" "default" "plain")))
      (is (equal "Pending" (storage-phase store "persistentvolumeclaims" "default" "silver")))
      (gr8s.resources::create-core-resource store "persistentvolumeclaims" (with-vac (storage-test-claim "gold") "gold") "default")
      (gr8s.resources::reconcile-storage-bindings store)
      (is (equal "Bound" (storage-phase store "persistentvolumeclaims" "default" "gold")))
      ;; A volume without a class goes to the claim without one.
      (gr8s.resources::create-core-resource store "persistentvolumes" (storage-test-volume "plain-volume" (merge-pathnames "plain/" path)) nil)
      (gr8s.resources::reconcile-storage-bindings store)
      (is (equal "Bound" (storage-phase store "persistentvolumeclaims" "default" "plain")))
      (is (equal "Pending" (storage-phase store "persistentvolumeclaims" "default" "silver"))))))

;; KEP-4876: the scheduler honours a CSINode's per-driver allocatable volume count.
(test csi-volume-limits-keep-a-node-within-its-allocatable-count
  (with-temporary-store (store path)
    (flet ((csi-volume (name handle)
             (let ((volume (storage-test-volume name (merge-pathnames (format nil "~A/" name) path))))
               (remhash "hostPath" (gethash "spec" volume))
               (setf (gethash "csi" (gethash "spec" volume))
                     (gr8s.resources::core-object "driver" "disk.example.test" "volumeHandle" handle))
               (gr8s.resources::create-core-resource store "persistentvolumes" volume nil)))
           (failure (pod)
             (gr8s.store::with-store-lock (store)
               (gr8s.resources::pod-node-storage-failure store pod (gr8s.controllers::get-node store "worker")))))
      (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "worker" :name "worker" :pod-cidr "10.88.0.0/24"))
      (gr8s.resources::create-core-resource
       store "csinodes"
       (gr8s.resources::core-object
        "metadata" (gr8s.resources::core-object "name" "worker")
        "spec" (gr8s.resources::core-object
                "drivers" (vector (gr8s.resources::core-object "name" "disk.example.test" "nodeID" "worker"
                                                               "allocatable" (gr8s.resources::core-object "count" 1)))))
       nil)
      (csi-volume "first-volume" "handle-1")
      (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "first") "default")
      (gr8s.resources::reconcile-storage-bindings store)
      (csi-volume "second-volume" "handle-2")
      (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "second") "default")
      (gr8s.resources::reconcile-storage-bindings store)
      (create-pod store (storage-test-pod "holder" "first" "worker"))
      ;; The driver's one volume is in use: another volume doesn't fit, the same one does.
      (is (equal "node(s) exceed max volume count" (failure (storage-test-pod "another" "second"))))
      (is (null (failure (storage-test-pod "sharer" "first"))))
      ;; Claim checks still come first, with their own reasons.
      (is (search "not found" (failure (storage-test-pod "missing" "absent")))))))

;; KEP-1495: dataSource and dataSourceRef are kept in step and validated, as upstream.
(test claim-data-sources-are-kept-in-step-and-validated
  (with-temporary-store (store path)
    (values path)
    (labels ((claim (name &rest fields)
               (let ((object (storage-test-claim name)))
                 (loop for (key value) on fields by #'cddr do (setf (gethash key (gethash "spec" object)) value))
                 object))
             (create (object) (gr8s.resources::create-core-resource store "persistentvolumeclaims" object "default"))
             (refused-p (object) (handler-case (progn (create object) nil) (error () t)))
             (ref (kind name &optional group)
               (let ((object (gr8s.resources::core-object "kind" kind "name" name)))
                 (when group (setf (gethash "apiGroup" object) group))
                 object)))
      (let ((spec (gethash "spec" (create (claim "from-source" "dataSource" (ref "PersistentVolumeClaim" "origin"))))))
        (is (equal "origin" (gethash "name" (gethash "dataSourceRef" spec)))))
      (let ((spec (gethash "spec" (create (claim "from-ref" "dataSourceRef" (ref "VolumeSnapshot" "snap" "snapshot.storage.k8s.io"))))))
        (is (equal "snap" (gethash "name" (gethash "dataSource" spec))))
        (is (equal "snapshot.storage.k8s.io" (gethash "apiGroup" (gethash "dataSource" spec)))))
      (is-true (refused-p (claim "core-kind" "dataSource" (ref "ConfigMap" "x"))))
      (is-true (refused-p (claim "nameless" "dataSourceRef" (gr8s.resources::core-object "kind" "PersistentVolumeClaim"))))
      (is-true (refused-p (claim "mismatch" "dataSource" (ref "PersistentVolumeClaim" "a")
                                 "dataSourceRef" (ref "PersistentVolumeClaim" "b"))))
      (is-true (refused-p (claim "elsewhere" "dataSourceRef" (let ((r (ref "PersistentVolumeClaim" "a")))
                                                               (setf (gethash "namespace" r) "other") r)))))))

(test storage-protection-preserves-in-use-claims-and-retained-data
  (with-temporary-store (store path)
    (let ((backing (merge-pathnames "provided/" path)))
      (ensure-directories-exist backing)
      (with-open-file (stream (merge-pathnames "keep" backing) :direction :output) (write-string "retained" stream))
      (gr8s.resources::create-core-resource store "persistentvolumes" (storage-test-volume "provided" backing) nil)
      (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "claim") "default")
      (gr8s.resources::reconcile-storage-bindings store)
      (create-pod store (storage-test-pod "consumer" "claim"))
      (gr8s.resources::delete-core-resource store "persistentvolumeclaims" "default" "claim")
      (is-true (gethash "deletionTimestamp" (gethash "metadata" (gr8s.resources::get-core-resource store "persistentvolumeclaims" "default" "claim"))))
      (gr8s.resources::reconcile-storage-bindings store)
      (is (equal "Bound" (storage-phase store "persistentvolumes" nil "provided")))
      (gr8s.store::remove-pod store "default" "consumer")
      (gr8s.resources::reconcile-storage-bindings store)
      (signals kubernetes-error (gr8s.resources::get-core-resource store "persistentvolumeclaims" "default" "claim"))
      (is (equal "Released" (storage-phase store "persistentvolumes" nil "provided")))
      (is (equal "retained" (uiop:read-file-string (merge-pathnames "keep" backing))))
      (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "claim") "default")
      (gr8s.resources::reconcile-storage-bindings store)
      (is (equal "Pending" (storage-phase store "persistentvolumeclaims" "default" "claim"))))))

(test delayed-binding-follows-real-consumer-node-and-volume-affinity
  (with-temporary-store (store path)
    (let ((class (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "local") "provisioner" "kubernetes.io/no-provisioner"
                                   "volumeBindingMode" "WaitForFirstConsumer"))
          (volume (storage-test-volume "local-pv" (merge-pathnames "local/" path) :class "local")))
      (gr8s.resources::create-core-resource store "storageclasses" class nil)
      (setf (gethash "nodeAffinity" (gethash "spec" volume))
            (gr8s.resources::core-object "required" (gr8s.resources::core-object "nodeSelectorTerms"
              (vector (gr8s.resources::core-object "matchExpressions" (vector (gr8s.resources::core-object "key" "kubernetes.io/hostname" "operator" "In" "values" #("worker-b"))))))))
      (gr8s.resources::create-core-resource store "persistentvolumes" volume nil)
      (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "claim" :class "local") "default")
      (gr8s.resources::reconcile-storage-bindings store)
      (is (equal "Pending" (storage-phase store "persistentvolumeclaims" "default" "claim")))
      (dolist (entry '(("worker-a" "a" "10.64.0.0/20") ("worker-b" "b" "10.64.16.0/20")))
        (let ((node (apply #'make-test-node entry)))
          (gr8s.controllers::register-node store node) (gr8s.controllers::mark-node-ready store (first entry) 1)))
      (let* ((pod (create-pod store (storage-test-pod "consumer" "claim")))
             (node (gr8s.controllers::schedule-pod store pod)))
        (is (equal "worker-b" (gr8s.model::node-record-name node)))
        (gr8s.resources::reconcile-storage-bindings store)
        (is (equal "Bound" (storage-phase store "persistentvolumeclaims" "default" "claim")))))))

(test read-write-once-pod-claims-go-to-the-first-pod-scheduled
  ;; KEP-2485: only a Pod already assigned holds a ReadWriteOncePod claim, so of two pending
  ;; Pods sharing one, the first scheduled gets it and the other waits; they never deadlock.
  (with-temporary-store (store path)
    (gr8s.resources::create-core-resource
     store "persistentvolumes" (storage-test-volume "single" (merge-pathnames "single/" path) :modes #("ReadWriteOncePod")) nil)
    (gr8s.resources::create-core-resource
     store "persistentvolumeclaims" (storage-test-claim "only" :modes #("ReadWriteOncePod")) "default")
    (gr8s.resources::reconcile-storage-bindings store)
    (let ((node (make-test-node "worker-a" "a" "10.64.0.0/20")))
      (gr8s.controllers::register-node store node) (gr8s.controllers::mark-node-ready store "worker-a" 1))
    (let ((first (create-pod store (storage-test-pod "first" "only")))
          (second (create-pod store (storage-test-pod "second" "only"))))
      (is-true (gr8s.controllers::schedule-pod store first))
      (is (null (gr8s.controllers::schedule-pod store second))))))

(test a-higher-priority-pod-preempts-the-holder-of-its-read-write-once-pod-claim
  ;; KEP-2485: as upstream's VolumeRestrictions in preemption, a lower-priority Pod on the node
  ;; holding the claim is a victim, and the preemptor is nominated there.
  (with-temporary-store (store path)
    (gr8s.resources::create-core-resource
     store "persistentvolumes" (storage-test-volume "single" (merge-pathnames "single/" path) :modes #("ReadWriteOncePod")) nil)
    (gr8s.resources::create-core-resource
     store "persistentvolumeclaims" (storage-test-claim "only" :modes #("ReadWriteOncePod")) "default")
    (gr8s.resources::reconcile-storage-bindings store)
    (let ((node (make-test-node "worker-a" "a" "10.64.0.0/20")))
      (gr8s.controllers::register-node store node) (gr8s.controllers::mark-node-ready store "worker-a" 1))
    (flet ((pod (name priority)
             (let ((pod (storage-test-pod name "only")))
               (setf (gethash "priority" (gethash "spec" (pod-to-object pod))) priority)
               (create-pod store pod))))
      (let ((holder (pod "holder" 0)))
        (is-true (gr8s.controllers::schedule-pod store holder))
        ;; A Pod of the same priority waits; preempting can't help it.
        (is (null (gr8s.controllers::schedule-pod store (pod "peer" 0))))
        (is-false (gr8s.kubelet::deletion-requested-p (get-pod store "default" "holder")))
        ;; A more important one preempts the holder and is nominated for its node.
        (let ((important (pod "important" 1000)))
          (is (null (gr8s.controllers::schedule-pod store important)))
          (is (equal "worker-a" (gethash (pod-uid important) (gr8s.store::pod-store-nominated-nodes store))))
          (is-true (gr8s.kubelet::deletion-requested-p (get-pod store "default" "holder"))))))))

(test pv-status-input-cannot-fabricate-binding-and-source-updates-are-immutable
  (with-temporary-store (store path)
    (let ((volume (storage-test-volume "provided" (merge-pathnames "provided/" path))))
      (setf (gethash "status" volume) (gr8s.resources::core-object "phase" "Bound"))
      (gr8s.resources::create-core-resource store "persistentvolumes" volume nil))
    (is (equal "Pending" (storage-phase store "persistentvolumes" nil "provided")))
    (signals kubernetes-error
      (gr8s.resources::update-core-resource store "persistentvolumes" nil "provided"
        (lambda (object) (setf (gethash "path" (gethash "hostPath" (gethash "spec" object))) "/another-path") object)))))


;; KEP-3762: lastPhaseTransitionTime is stamped at creation and when a status write changes the phase.
(test persistent-volume-phase-transitions-are-timestamped
  (with-temporary-store (store path)
    (flet ((status () (gethash "status" (gr8s.resources::get-core-resource store "persistentvolumes" nil "provided")))
           (write-status (phase &optional time)
             (let ((gr8s.resources::*storage-status-write* t))
               (gr8s.resources::update-core-resource store "persistentvolumes" nil "provided"
                 (lambda (object)
                   (setf (gethash "phase" (gethash "status" object)) phase)
                   (when time (setf (gethash "lastPhaseTransitionTime" (gethash "status" object)) time))
                   object)))))
      (gr8s.resources::create-core-resource store "persistentvolumes" (storage-test-volume "provided" (merge-pathnames "provided/" path)) nil)
      (let ((created (gethash "lastPhaseTransitionTime" (status))))
        (is (stringp created))
        ;; A write that keeps the phase keeps the time.
        (write-status "Pending" "2000-01-01T00:00:00Z")
        (write-status "Pending")
        (is (equal "2000-01-01T00:00:00Z" (gethash "lastPhaseTransitionTime" (status)))))
      ;; Changing the phase stamps a new time, unless the client gives one.
      (write-status "Available")
      (is (not (equal "2000-01-01T00:00:00Z" (gethash "lastPhaseTransitionTime" (status)))))
      (write-status "Released" "2001-02-03T04:05:06Z")
      (is (equal "2001-02-03T04:05:06Z" (gethash "lastPhaseTransitionTime" (status)))))))

(test assigned-pvc-mounts-use-real-retained-data-and-verified-uid-reservations
  (with-temporary-store (store path)
    (let* ((backing (merge-pathnames "backing/" path))
           (agent-store (open-store (merge-pathnames "agent/" path)))
           (runtime (gr8s.runtime.containerd::make-containerd-runtime :log-root (merge-pathnames "pod-logs/" path))))
      (ensure-directories-exist backing)
      (with-open-file (stream (merge-pathnames "original" backing) :direction :output) (write-string "real storage" stream))
      (gr8s.resources::create-core-resource store "persistentvolumes" (storage-test-volume "provided" backing) nil)
      (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "claim") "default")
      (gr8s.resources::reconcile-storage-bindings store)
      (let* ((pod (create-pod store (storage-test-pod "consumer" "claim")))
             (assignment (gr8s.controllers::pod-assignment pod store)))
        (is (= 2 (length (slot-value assignment 'gr8s.node.v1::resource-objects-json))))
        (gr8s.kubelet::install-assigned-resource-objects agent-store (list assignment))
        (setf (gr8s.runtime.containerd::containerd-runtime-resource-store runtime) agent-store)
        (let* ((mount (first (gr8s.kubelet::containerd-pod-mounts runtime pod (aref (pod-containers pod) 0))))
               (source (pathname (gr8s.cri.v1::host-path mount))))
          (is (equal (truename backing) (truename source)))
          (is (equal "real storage" (uiop:read-file-string (merge-pathnames "original" (uiop:ensure-directory-pathname source)))))
          (is-false (gr8s.cri.v1::readonly mount)))
        (let ((volume (gr8s.resources::get-core-resource store "persistentvolumes" nil "provided")))
          (setf (gethash "uid" (gethash "claimRef" (gethash "spec" volume))) "another-claim")
          (let* ((claim (gr8s.resources::get-core-resource store "persistentvolumeclaims" "default" "claim"))
                 (objects (list claim volume)))
            (setf (slot-value assignment 'gr8s.node.v1::resource-objects-json)
                  (mapcar (lambda (object) (trivial-utf-8:string-to-utf-8-bytes (com.inuoe.jzon:stringify object))) objects)))
          (signals kubernetes-error (gr8s.kubelet::assignment-resource-objects assignment)))
        (is (equal "real storage" (uiop:read-file-string (merge-pathnames "original" backing))))))))

(test real-hostpath-type-checks-fail-before-cri-and-create-only-explicit-types
  (with-temporary-store (store path)
    (values store)
    (let ((directory (merge-pathnames "created/" path)) (file (merge-pathnames "created/file" path)))
      (gr8s.kubelet::materialize-host-storage-source (gr8s.resources::core-object "path" (namestring directory) "type" "DirectoryOrCreate"))
      (is-true (uiop:directory-exists-p directory))
      (gr8s.kubelet::materialize-host-storage-source (gr8s.resources::core-object "path" (namestring file) "type" "FileOrCreate"))
      (is-true (probe-file file))
      (signals gr8s.runtime::runtime-error (gr8s.kubelet::materialize-host-storage-source (gr8s.resources::core-object "path" (namestring directory) "type" "File")))
      (signals gr8s.runtime::runtime-error (gr8s.kubelet::materialize-host-storage-source (gr8s.resources::core-object "path" (namestring file) "type" "Directory")))
      (signals gr8s.runtime::runtime-error (gr8s.kubelet::materialize-host-storage-source (gr8s.resources::core-object "path" (namestring (merge-pathnames "absent/" path)) "type" "Directory")))
      ;; Untyped, a missing source is left for the CRI runtime to create, as upstream StatefulSet tests expect.
      (let ((untyped (merge-pathnames "untyped/" path)))
        (is (equal (namestring untyped)
                   (namestring (gr8s.kubelet::materialize-host-storage-source (gr8s.resources::core-object "path" (namestring untyped))))))
        (is-false (uiop:directory-exists-p untyped)))
      ;; A local PV's directory must already exist.
      (signals gr8s.runtime::runtime-error
        (gr8s.kubelet::materialize-host-storage-source (gr8s.resources::core-object "path" (namestring (merge-pathnames "absent/" path))) :local t)))))

(test retroactive-default-class-respects-explicit-opt-out
  (with-temporary-store (store path)
    (let ((claim (storage-test-claim "implicit")))
      (remhash "storageClassName" (gethash "spec" claim))
      (gr8s.resources::create-core-resource store "persistentvolumeclaims" claim "default"))
    (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "opt-out") "default")
    (gr8s.resources::create-core-resource store "storageclasses"
      (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "default-class" "annotations"
                           (gr8s.resources::core-object "storageclass.kubernetes.io/is-default-class" "true"))
                        "provisioner" "kubernetes.io/no-provisioner") nil)
    (gr8s.resources::create-core-resource store "persistentvolumes"
      (storage-test-volume "provided" (merge-pathnames "provided/" path) :class "default-class") nil)
    (gr8s.resources::reconcile-storage-bindings store)
    (let ((claim (gr8s.resources::get-core-resource store "persistentvolumeclaims" "default" "implicit")))
      (is (equal "default-class" (gethash "storageClassName" (gethash "spec" claim))))
      (is (equal "Bound" (gethash "phase" (gethash "status" claim)))))
    (is (equal "" (gethash "storageClassName" (gethash "spec" (gr8s.resources::get-core-resource store "persistentvolumeclaims" "default" "opt-out")))))
    (is (equal "Pending" (storage-phase store "persistentvolumeclaims" "default" "opt-out")))))

(test unsupported-prebound-source-reserves-exact-uid-without-fabricating-a-mount
  (with-temporary-store (store path)
    (let* ((claim (storage-test-claim "claim"))
           (volume (storage-test-volume "unsupported" (merge-pathnames "unused/" path))))
      (setf (gethash "volumeName" (gethash "spec" claim)) "unsupported")
      (setf claim (gr8s.resources::create-core-resource store "persistentvolumeclaims" claim "default"))
      (remhash "hostPath" (gethash "spec" volume))
      (setf (gethash "csi" (gethash "spec" volume)) (gr8s.resources::core-object "driver" "example.test" "volumeHandle" "admin-volume")
            (gethash "claimRef" (gethash "spec" volume))
            (gr8s.resources::core-object "name" "claim" "namespace" "default" "uid" (gethash "uid" (gethash "metadata" claim))))
      (gr8s.resources::create-core-resource store "persistentvolumes" volume nil)
      (gr8s.resources::reconcile-storage-bindings store)
      (is (equal "Bound" (storage-phase store "persistentvolumeclaims" "default" "claim")))
      (is (equal "Bound" (storage-phase store "persistentvolumes" nil "unsupported")))
      (let* ((bound (gr8s.resources::get-core-resource store "persistentvolumes" nil "unsupported"))
             (runtime (gr8s.runtime.containerd::make-containerd-runtime :log-root (merge-pathnames "pod-logs/" path))))
        (is (equal (gethash "uid" (gethash "metadata" claim)) (gethash "uid" (gethash "claimRef" (gethash "spec" bound)))))
        (setf (gr8s.runtime.containerd::containerd-runtime-resource-store runtime) store)
        (signals gr8s.runtime::runtime-error
          (gr8s.kubelet::materialize-persistent-claim-volume runtime (storage-test-pod "consumer" "claim")
             (gr8s.resources::core-object "claimName" "claim")))))))

(test empty-storage-topology-term-matches-no-nodes
  (let ((node (make-test-node "worker-a" "a" "10.64.0.0/20")))
    (is-false (gr8s.resources::storage-class-topology-matches-p
                (gr8s.resources::core-object "allowedTopologies" (vector (gr8s.resources::core-object))) node))))

(test rox-binding-does-not-override-explicit-pod-mount-flags
  (with-temporary-store (store path)
    (gr8s.resources::create-core-resource store "persistentvolumes"
      (storage-test-volume "rox" (merge-pathnames "rox/" path) :modes #("ReadOnlyMany")) nil)
    (gr8s.resources::create-core-resource store "persistentvolumeclaims"
      (storage-test-claim "claim" :modes #("ReadOnlyMany")) "default")
    (gr8s.resources::reconcile-storage-bindings store)
    (let ((runtime (gr8s.runtime.containerd::make-containerd-runtime :log-root (merge-pathnames "pod-logs/" path))))
      (setf (gr8s.runtime.containerd::containerd-runtime-resource-store runtime) store)
      (dolist (flags '((nil nil nil) (t nil t) (nil t t)))
        (destructuring-bind (source-readonly mount-readonly expected) flags
          (let* ((object (pod-to-object (storage-test-pod "consumer" "claim")))
                 (spec (gethash "spec" object)) (container (aref (gethash "containers" spec) 0)))
            (setf (gethash "readOnly" (gethash "persistentVolumeClaim" (aref (gethash "volumes" spec) 0))) source-readonly
                  (gethash "readOnly" (aref (gethash "volumeMounts" container) 0)) mount-readonly)
            (let* ((pod (parse-pod object))
                   (mount (first (gr8s.kubelet::containerd-pod-mounts runtime pod (aref (pod-containers pod) 0)))))
              (is (eql expected (gr8s.cri.v1::readonly mount))))))))))

(test prebound-pairs-bind-as-given-and-unschedulable-pods-say-why
  ;; The SchedulerPredicates spec pre-binds a local PV whose class differs from the
  ;; claim's defaulted one, with node affinity naming nodes that don't exist.
  (with-temporary-store (store path)
    (ready-node store "worker-a" "a" "10.64.0.0/20")
    (gr8s.resources::seed-default-storage-class store path :path (namestring (merge-pathnames "local-path" path)))
    (let ((volume (storage-test-volume "pv-prebound" (merge-pathnames "local/" path))))
      (remhash "hostPath" (gethash "spec" volume))
      (setf (gethash "local" (gethash "spec" volume)) (gr8s.resources::core-object "path" "/tmp")
            (gethash "nodeAffinity" (gethash "spec" volume))
            (gr8s.resources::core-object "required" (gr8s.resources::core-object "nodeSelectorTerms"
                                           (vector (gr8s.resources::core-object "matchExpressions"
                                                    (vector (gr8s.resources::core-object "key" "kubernetes.io/hostname" "operator" "In"
                                                                               "values" #("worker-a" "absent-1" "absent-2")))))))
            (gethash "claimRef" (gethash "spec" volume)) (gr8s.resources::core-object "name" "data" "namespace" "default"))
      (gr8s.resources::create-core-resource store "persistentvolumes" volume nil))
    (let ((claim (storage-test-claim "data")))
      (remhash "storageClassName" (gethash "spec" claim))
      (setf (gethash "volumeName" (gethash "spec" claim)) "pv-prebound")
      (is (equal "local-path" (gethash "storageClassName" (gethash "spec" (gr8s.resources::create-core-resource store "persistentvolumeclaims" claim "default"))))))
    (gr8s.resources::reconcile-storage-bindings store)
    (is (equal "Bound" (storage-phase store "persistentvolumeclaims" "default" "data")))
    (is (equal "Bound" (storage-phase store "persistentvolumes" nil "pv-prebound")))
    (let ((pod (create-pod store (storage-test-pod "consumer" "data"))))
      (is (equal "worker-a" (gr8s.model::node-record-name (gr8s.controllers::schedule-pod store pod)))))
    ;; A missing claim is reported as the scheduler reports it.
    (let ((pod (create-pod store (storage-test-pod "orphan" "missing"))))
      (is (null (gr8s.controllers::schedule-pod store pod)))
      (is (equal "0/1 nodes are available: 1 persistentvolumeclaim \"missing\" not found. preemption: 0/1 nodes are available: 1 Preemption is not helpful for scheduling.."
                 (gr8s.store::with-store-lock (store) (gr8s.resources::pod-unschedulable-message store pod)))))))


(test local-volumes-take-the-pods-fs-group-without-following-links
  (with-temporary-store (store path)
    (let* ((runtime (gr8s.runtime.containerd::%make-containerd-runtime :log-root (merge-pathnames "logs/" path) :resource-store store))
           (backing (merge-pathnames "local/" path)) (outside (merge-pathnames "outside" path))
           (gid (sb-posix:getgid)) (volume (storage-test-volume "local-pv" backing)))
      (ensure-directories-exist (merge-pathnames "nested/" backing))
      (dolist (file (list (merge-pathnames "file" backing) outside))
        (with-open-file (out file :direction :output) (write-string "x" out))
        (sb-posix:chmod (namestring file) #o600))
      (sb-posix:chmod (namestring backing) #o755)
      (sb-posix:chmod (namestring (merge-pathnames "nested/" backing)) #o755)
      (sb-posix:symlink (namestring outside) (namestring (merge-pathnames "escape" backing)))
      (remhash "hostPath" (gethash "spec" volume))
      (setf (gethash "local" (gethash "spec" volume)) (gr8s.resources::core-object "path" (string-right-trim "/" (namestring backing)))
            (gethash "nodeAffinity" (gethash "spec" volume))
            (gr8s.resources::core-object "required" (gr8s.resources::core-object "nodeSelectorTerms"
                                           (vector (gr8s.resources::core-object "matchExpressions"
                                                    (vector (gr8s.resources::core-object "key" "kubernetes.io/hostname" "operator" "In" "values" #("worker-a"))))))))
      (gr8s.resources::create-core-resource store "persistentvolumes" volume nil)
      (gr8s.resources::create-core-resource store "persistentvolumeclaims" (storage-test-claim "data") "default")
      (gr8s.resources::reconcile-storage-bindings store)
      (let* ((object (pod-to-object (storage-test-pod "consumer" "data" "worker-a"))))
        (setf (gethash "securityContext" (gethash "spec" object)) (gr8s.resources::core-object "fsGroup" gid))
        (let* ((pod (create-pod store (parse-pod object)))
               (source (aref (gethash "volumes" (gethash "spec" (pod-to-object pod))) 0)))
          (flet ((mode (file) (logand #o7777 (sb-posix:stat-mode (sb-posix:lstat (namestring file))))))
            (gr8s.kubelet::materialize-pod-volume runtime pod source)
            (is (= #o2775 (mode (string-right-trim "/" (namestring backing)))))
            (is (= #o2775 (mode (merge-pathnames "nested" backing))))
            (is (= #o660 (mode (merge-pathnames "file" backing))))
            (is (= gid (sb-posix:stat-gid (sb-posix:stat (namestring (merge-pathnames "file" backing))))))
            ;; The link is re-owned but never followed.
            (is (= #o600 (mode outside)))
            ;; OnRootMismatch leaves a matching root's contents alone.
            (sb-posix:chmod (namestring (merge-pathnames "file" backing)) #o600)
            (setf (gethash "fsGroupChangePolicy" (gethash "securityContext" (gethash "spec" (pod-to-object pod)))) "OnRootMismatch")
            (gr8s.kubelet::materialize-pod-volume runtime pod source)
            (is (= #o600 (mode (merge-pathnames "file" backing))))
            ;; A root that is itself a link, as a dir-link local PV is, is walked as its target.
            (let ((link (string-right-trim "/" (namestring (merge-pathnames "link-root" path)))))
              (sb-posix:symlink (string-right-trim "/" (namestring backing)) link)
              (sb-posix:chmod (namestring (merge-pathnames "file" backing)) #o600)
              (gr8s.kubelet::apply-volume-fs-group link gid)
              (is (= #o660 (mode (merge-pathnames "file" backing)))))))))))

(test volume-gid-annotations-join-the-containers-supplemental-groups
  ;; The PersistentVolumes NFS specs check that a container's groups include the PV's
  ;; pv.beta.kubernetes.io/gid, as a kubelet adds it.
  (with-temporary-store (store path)
    (flet ((volume (name gid)
             (let ((object (storage-test-volume name (merge-pathnames (format nil "~A/" name) path))))
               (setf (gethash "annotations" (gethash "metadata" object)) (gr8s.resources::core-object "pv.beta.kubernetes.io/gid" gid))
               (gr8s.resources::create-core-resource store "persistentvolumes" object nil)))
           (claim (name volume)
             (let ((object (storage-test-claim name)))
               (when volume (setf (gethash "volumeName" (gethash "spec" object)) volume))
               (gr8s.resources::create-core-resource store "persistentvolumeclaims" object "default"))))
      (volume "annotated" "777") (claim "data" "annotated")
      (volume "garbled" "not-a-gid") (claim "other" "garbled")
      (claim "unbound" nil)
      (gr8s.resources::reconcile-storage-bindings store)
      (let* ((object (pod-to-object (storage-test-pod "consumer" "data"))))
        (setf (gethash "volumes" (gethash "spec" object))
              (concatenate 'vector (gethash "volumes" (gethash "spec" object))
                           (vector (gr8s.resources::core-object "name" "other" "persistentVolumeClaim" (gr8s.resources::core-object "claimName" "other"))
                                   (gr8s.resources::core-object "name" "unbound" "persistentVolumeClaim" (gr8s.resources::core-object "claimName" "unbound"))))
              (gethash "securityContext" (gethash "spec" object)) (gr8s.resources::core-object "supplementalGroups" #(5 777)))
        (let* ((pod (create-pod store (parse-pod object)))
               (groups (gr8s.kubelet::pod-volume-supplemental-groups store pod)))
          (is (equal '(777) groups))
          (is (equal '(5 777)
                     (coerce (gr8s.cri.v1::supplemental-groups
                              (gr8s.kubelet::containerd-pod-security-context pod (aref (pod-containers pod) 0) :volume-groups groups))
                             'list)))
          (is (equal '(5 777 1234)
                     (coerce (gr8s.cri.v1::supplemental-groups
                              (gr8s.kubelet::containerd-pod-security-context pod (aref (pod-containers pod) 0) :volume-groups '(1234)))
                             'list))))))))
(in-suite gr8s)

;; KEP-1790: a claim's resize statuses and allocated resources are validated as upstream's
;; ValidatePersistentVolumeClaimStatusUpdate validates them.
(test claim-resize-status-writes-are-validated
  (with-temporary-store (store path)
    (values path)
    (gr8s.resources::create-core-resource
     store "persistentvolumeclaims"
     (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "claim")
                                  "spec" (gr8s.resources::core-object
                                          "accessModes" #("ReadWriteOnce")
                                          "resources" (gr8s.resources::core-object
                                                       "requests" (gr8s.resources::core-object "storage" "1Gi"))))
     "default")
    (flet ((write-status (statuses allocated)
             (let ((gr8s.resources::*storage-status-write* t))
               (gr8s.resources::update-core-resource
                store "persistentvolumeclaims" "default" "claim"
                (lambda (old)
                  (let ((copy (gr8s.resources::copy-core-object old)))
                    (when statuses (setf (gethash "allocatedResourceStatuses" (gethash "status" copy)) statuses))
                    (when allocated (setf (gethash "allocatedResources" (gethash "status" copy)) allocated))
                    copy))))))
      (finishes (write-status (gr8s.resources::core-object "storage" "ControllerResizeInProgress")
                              (gr8s.resources::core-object "storage" "2Gi")))
      (finishes (write-status (gr8s.resources::core-object "example.com/thing" "NodeResizePending") nil))
      (dolist (case (list (list (gr8s.resources::core-object "storage" "NodeResizeFailed") nil "Unsupported value: \"storage\"")
                          (list (gr8s.resources::core-object "cpu" "NodeResizePending") nil "supported values: \"storage\"")
                          (list nil (gr8s.resources::core-object "storage" "lots") "status.allocatedResources")))
        (handler-case (progn (apply #'write-status (subseq case 0 2)) (fail "~S was accepted" case))
          (kubernetes-error (condition)
            (is (search (third case) (princ-to-string condition)) "~A" condition)))))))
