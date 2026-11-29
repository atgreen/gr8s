;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Resolve authenticated PV/PVC assignments to real host filesystem paths.
;;;; Only a provisioned volume's own directory is created here; nothing is reformatted.
;;;; Source type and binding ownership are checked before CRI receives a mount.

(in-package #:gr8s.kubelet)

(defun pod-persistent-resource-objects (store pod)
  "Project only a Pod's referenced claims and their exact bound volumes."
  (let ((result nil))
    (dolist (name (storage-pod-claim-names pod))
      (let ((claim (handler-case (get-core-resource store "persistentvolumeclaims" (pod-namespace pod) name)
                     (kubernetes-error (condition) (unless (= 404 (kubernetes-error-status-code condition)) (error condition))))))
        (when claim
          (push claim result)
          (let* ((volume-name (gethash "volumeName" (gethash "spec" claim)))
                 (volume (and volume-name
                              (handler-case (get-core-resource store "persistentvolumes" nil volume-name)
                                (kubernetes-error (condition) (unless (= 404 (kubernetes-error-status-code condition)) (error condition)))))))
            (when (and volume (storage-claim-ref-matches-p volume claim))
              (push volume result)
              (setf result (append (pod-csi-volume-objects store pod volume) result)))))))
    (loop for volume across (gethash "volumes" (gethash "spec" (pod-to-object pod)) #())
          when (gethash "csi" volume)
            do (let ((driver (optional-core-resource store "csidrivers" nil (gethash "driver" (gethash "csi" volume)))))
                 (when driver (push driver result))))
    result))

(defun optional-core-resource (store resource namespace name)
  "Return one stored object, or NIL only for a genuine NotFound."
  (handler-case (get-core-resource store resource namespace name)
    (kubernetes-error (condition)
      (unless (= 404 (kubernetes-error-status-code condition)) (error condition)))))

(defun pod-csi-volume-objects (store pod volume)
  "Project what an agent needs to publish a bound CSI VOLUME for POD on its node."
  (let ((source (gethash "csi" (gethash "spec" volume))))
    (when source
      (let ((driver (gethash "driver" source)) (handle (gethash "volumeHandle" source)))
        (remove nil
                (append
                 (list (optional-core-resource store "csidrivers" nil driver)
                       (optional-core-resource store "volumeattachments" nil
                                               (volume-attachment-name driver handle (or (pod-node-name pod) ""))))
                 (loop for field in '("nodeStageSecretRef" "nodePublishSecretRef")
                       for reference = (gethash field source)
                       when reference
                         collect (optional-core-resource store "secrets" (gethash "namespace" reference)
                                                         (gethash "name" reference)))))))))

(defun csi-volume-secret-reference-p (secret projected)
  "Return whether a PV among PROJECTED names SECRET as one of its CSI secrets."
  (let ((metadata (gethash "metadata" secret)))
    (some (lambda (object)
            (let ((source (and (equal "PersistentVolume" (gethash "kind" object))
                               (gethash "csi" (gethash "spec" object)))))
              (and source
                   (some (lambda (field)
                           (let ((reference (gethash field source)))
                             (and reference
                                  (equal (gethash "name" metadata) (gethash "name" reference))
                                  (equal (gethash "namespace" metadata) (gethash "namespace" reference)))))
                         '("nodeStageSecretRef" "nodePublishSecretRef")))))
          projected)))

(defun assigned-storage-resource-p (object pod projected)
  "Reject unreferenced claims, forged PV reservations and cross-namespace projection."
  (let* ((metadata (gethash "metadata" object))
         (name (gethash "name" metadata)) (namespace (gethash "namespace" metadata)))
    (cond
      ((equal "CSIDriver" (gethash "kind" object))
       (or (some (lambda (volume)
                   (let ((source (gethash "csi" volume)))
                     (and source (equal name (gethash "driver" source)))))
                 (gethash "volumes" (gethash "spec" (pod-to-object pod)) #()))
           (some (lambda (other)
                   (let ((source (and (equal "PersistentVolume" (gethash "kind" other))
                                      (gethash "csi" (gethash "spec" other)))))
                     (and source (equal name (gethash "driver" source)))))
                 projected)))
      ((equal "VolumeAttachment" (gethash "kind" object))
       (and (equal (pod-node-name pod) (gethash "nodeName" (gethash "spec" object)))
            (some (lambda (other)
                    (and (equal "PersistentVolume" (gethash "kind" other))
                         (equal (storage-resource-name other)
                                (gethash "persistentVolumeName" (gethash "source" (gethash "spec" object))))))
                  projected)))
      ((equal "PersistentVolumeClaim" (gethash "kind" object))
       (and (equal namespace (pod-namespace pod)) (member name (storage-pod-claim-names pod) :test #'equal)))
      ((equal "PersistentVolume" (gethash "kind" object))
       (and (member namespace '(nil "") :test #'equal)
            (some (lambda (claim)
                    (and (equal "PersistentVolumeClaim" (gethash "kind" claim))
                         (equal (pod-namespace pod) (gethash "namespace" (gethash "metadata" claim)))
                         (member (storage-resource-name claim) (storage-pod-claim-names pod) :test #'equal)
                         (equal name (gethash "volumeName" (gethash "spec" claim)))
                         (storage-claim-ref-matches-p object claim))) projected))))))

(defun stat-host-storage-path (path)
  "Return the actual source stat, preserving failures other than a missing path."
  (handler-case (sb-posix:stat path)
    (sb-posix:syscall-error (condition)
      (unless (= sb-posix:enoent (sb-posix:syscall-errno condition)) (error condition)))))

(defun materialize-host-storage-source (source &key local)
  "Validate a real hostPath/local source and create only explicitly requested types."
  (let* ((path (gethash "path" source)) (type (if local "Directory" (gethash "type" source "")))
         (stat nil))
    (unless (storage-absolute-path-p path)
      (error 'runtime-error :message "Volume host path is not a safe absolute path"))
    (setf stat (stat-host-storage-path path))
    (unless stat
      (cond
        ((equal type "DirectoryOrCreate") (ensure-directories-exist (uiop:ensure-directory-pathname path)))
        ((equal type "FileOrCreate")
         ;; Kubernetes FileOrCreate does not create a missing parent directory.
         (handler-case
             (sb-posix:close (sb-posix:open path (logior sb-posix:o-wronly sb-posix:o-creat sb-posix:o-excl) #o644))
           (sb-posix:syscall-error (condition)
             (unless (= sb-posix:eexist (sb-posix:syscall-errno condition)) (error condition))))))
      (setf stat (stat-host-storage-path path)))
    ;; An untyped hostPath is unchecked, as in Kubernetes: the CRI runtime creates a missing
    ;; source as a directory, so gr8s still creates only what a type asks for.
    (when (and (null stat) (not local) (equal type ""))
      (return-from materialize-host-storage-source (pathname path)))
    (unless stat (error 'runtime-error :message "Persistent storage source does not exist on this node"))
    (let* ((kind (logand (sb-posix:stat-mode stat) #o170000))
           (expected (cond ((member type '("Directory" "DirectoryOrCreate") :test #'equal) #o040000)
                           ((member type '("File" "FileOrCreate") :test #'equal) #o100000)
                           ((equal type "Socket") #o140000) ((equal type "CharDevice") #o020000)
                           ((equal type "BlockDevice") #o060000))))
      (when (and expected (/= expected kind))
        (error 'runtime-error :message (format nil "Volume source is not the requested hostPath type ~A" type))))
    (pathname path)))

#+linux
(sb-alien:define-alien-routine ("openat" %volume-openat) sb-alien:int
  (directory sb-alien:int) (name sb-alien:c-string) (flags sb-alien:int) (mode sb-alien:unsigned-int))

#+linux
(sb-alien:define-alien-routine ("fchownat" %volume-fchownat) sb-alien:int
  (directory sb-alien:int) (name sb-alien:c-string) (owner sb-alien:unsigned-int)
  (group sb-alien:unsigned-int) (flags sb-alien:int))

#+linux
(sb-alien:define-alien-routine ("unlinkat" %volume-unlinkat) sb-alien:int
  (directory sb-alien:int) (name sb-alien:c-string) (flags sb-alien:int))

#+linux
(sb-alien:define-alien-routine ("fdopendir" %volume-fdopendir) (* t) (descriptor sb-alien:int))

(defun volume-call (result name)
  "Return RESULT, what a descriptor call NAME returned, or signal the error errno describes."
  (if (minusp result)
      (error 'sb-posix:syscall-error :name name :errno (sb-alien:get-errno))
      result))

;;; A tenant can rename and relink the names in its volume while root walks it, so the
;;; walks below hold a descriptor for each directory and reach each entry only beneath
;;; one: a full path re-resolved later could lead through a swapped-in symbolic link to
;;; a host file (podster-g4nm.19).

(defun open-volume-entry (directory name)
  "Return an O_PATH descriptor for entry NAME of the directory descriptor DIRECTORY,
for the link itself when NAME is a symbolic link: never what it points to."
  ;; O_PATH|O_CLOEXEC|O_NOFOLLOW
  (volume-call (%volume-openat directory name (logior #x200000 #x80000 sb-posix:o-nofollow) 0) 'openat))

(defun open-volume-directory (entry)
  "Return a readable descriptor for ENTRY, an O_PATH descriptor of a directory: the same inode."
  ;; O_RDONLY|O_DIRECTORY|O_CLOEXEC
  (volume-call (%volume-openat entry "." (logior sb-posix:o-rdonly sb-posix:o-directory #x80000) 0) 'openat))

(defun volume-directory-names (directory)
  "Return the names in the directory descriptor DIRECTORY but . and .., leaving it open."
  (let* ((copy (sb-posix:dup directory))
         (handle (%volume-fdopendir copy)))
    (when (sb-alien:null-alien handle)
      (let ((errno (sb-alien:get-errno)))
        (sb-posix:close copy)
        (error 'sb-posix:syscall-error :name 'fdopendir :errno errno)))
    (unwind-protect
         (loop for entry = (sb-posix:readdir handle)
               until (sb-alien:null-alien entry)
               unless (member (sb-posix:dirent-name entry) '("." "..") :test #'equal)
                 collect (sb-posix:dirent-name entry))
      (sb-posix:closedir handle))))

(defun apply-volume-fs-group (root group &key readonly policy)
  "Give the tree at ROOT to filesystem GROUP as the kubelet's SetVolumeOwnership does: each
entry is lchowned to GROUP and gains group rw (r when READONLY), and each directory also gains
group x and setgid. Links are re-owned but never followed or chmodded. With POLICY
OnRootMismatch, a root already owned by GROUP with those bits is left as it is.
Each entry is changed through a descriptor for it, opened beneath its directory's."
  ;; The kubelet walks the volume's mount, a real directory, so a root that is a link is
  ;; resolved once, as a dir-link local PV's path is. Nothing below it is followed.
  (let* ((root (string-right-trim "/" (or (canonical-linux-subpath (namestring root) :allow-missing t)
                                          (namestring root))))
         (mask (if readonly #o440 #o660))
         (stat (sb-posix:lstat root)))
    (unless (and (equal policy "OnRootMismatch")
                 (= group (sb-posix:stat-gid stat))
                 (= (logior mask #o2110) (logand (logior mask #o2110) (sb-posix:stat-mode stat))))
      (labels ((own (entry)
                 ;; ENTRY, an O_PATH descriptor, names one inode, which no rename can swap.
                 (let* ((stat (sb-posix:fstat entry))
                        (kind (logand #o170000 (sb-posix:stat-mode stat)))
                        (mode (logior (logand #o7777 (sb-posix:stat-mode stat)) mask
                                      (if (= kind #o040000) #o2110 0))))
                   ;; AT_EMPTY_PATH: ENTRY itself, a link included.
                   (volume-call (%volume-fchownat entry "" #xffffffff group #x1000) 'fchownat)
                   (cond ((= kind #o120000))
                         ((= kind #o040000)
                          (let ((directory (open-volume-directory entry)))
                            (unwind-protect
                                 (progn
                                   (sb-posix:fchmod directory mode)
                                   (dolist (name (volume-directory-names directory))
                                     (let ((child (open-volume-entry directory name)))
                                       (unwind-protect (own child) (sb-posix:close child)))))
                              (sb-posix:close directory))))
                         ;; The proc descriptor path names the pinned inode, so chmod
                         ;; cannot follow a replaced name (an O_PATH descriptor has no fchmod).
                         (t (sb-posix:chmod (format nil "/proc/self/fd/~D" entry) mode))))))
        ;; AT_FDCWD: ROOT is absolute.
        (let ((entry (open-volume-entry -100 root)))
          (unwind-protect (own entry) (sb-posix:close entry)))))))

(defun ensure-provisioned-local-directory (path)
  "Create a provisioned directory writable by whichever user a workload runs as."
  (unless (stat-host-storage-path path)
    (ensure-directories-exist (uiop:ensure-directory-pathname path))
    (sb-posix:chmod path #o777)))

(defun claim-owned-by-pod-p (claim pod)
  "Return whether POD owns CLAIM, as a generic ephemeral volume's claim must be."
  (some (lambda (owner) (and (equal "Pod" (gethash "kind" owner)) (equal (pod-uid pod) (gethash "uid" owner))))
        (gethash "ownerReferences" (gethash "metadata" claim) #())))

(defun materialize-persistent-claim-volume (runtime pod source &optional (volume-name (gethash "claimName" source)) require-owner)
  "Resolve a real filesystem PV only after checking exact claim UID ownership."
  (let* ((store (containerd-runtime-resource-store runtime))
         (claim (handler-case (get-core-resource store "persistentvolumeclaims" (pod-namespace pod) (gethash "claimName" source))
                  (kubernetes-error () (error 'runtime-error :message "PersistentVolumeClaim is not available to the assigned Pod"))))
         (bound-name (gethash "volumeName" (gethash "spec" claim)))
         (volume (and bound-name (handler-case (get-core-resource store "persistentvolumes" nil bound-name)
                                   (kubernetes-error () nil)))))
    (when (and require-owner (not (claim-owned-by-pod-p claim pod)))
      (error 'runtime-error :message "An existing PersistentVolumeClaim is not owned by this Pod's ephemeral volume"))
    (unless (and volume (storage-claim-ref-matches-p volume claim)
                 (equal "Bound" (gethash "phase" (gethash "status" claim (core-object))))
                 (equal "Bound" (gethash "phase" (gethash "status" volume (core-object)))))
      (error 'runtime-error :message "PersistentVolumeClaim has no valid bound volume on this node"))
    (unless (and (storage-native-volume-p volume)
                 (not (storage-node-affinity-excludes-node-name-p volume (or (pod-node-name pod) ""))))
      (error 'runtime-error :message "Persistent volume source, mode, mount options or node affinity is unavailable"))
    (let* ((spec (gethash "spec" volume)) (kind (storage-source-kind spec))
           (annotations (gethash "annotations" (gethash "metadata" volume) (core-object)))
           (provisioner (gethash +provisioned-by-annotation+ annotations))
           (claim-readonly (eq t (gethash "readOnly" source))))
      (when (equal kind "csi")
        (multiple-value-bind (path readonly) (materialize-persistent-csi-volume store pod volume-name volume)
          (return-from materialize-persistent-claim-volume (values path (or claim-readonly readonly)))))
      (if (equal kind "nfs")
          (values (materialize-pod-nfs-volume runtime pod volume-name (gethash "nfs" spec)
                                              (gethash "mountOptions" spec)
                                              :share (when (equal provisioner +nfs-provisioner+)
                                                       (gethash +nfs-share-annotation+ annotations)))
                  (or claim-readonly (eq t (gethash "readOnly" (gethash "nfs" spec)))))
          (progn
            (when (equal provisioner +local-path-provisioner+)
              (ensure-provisioned-local-directory (gethash "path" (gethash kind spec))))
            (let ((path (materialize-host-storage-source (gethash kind spec) :local (equal kind "local")))
                  (context (gethash "securityContext" (gethash "spec" (pod-to-object pod)))))
              ;; As in Kubernetes, a local volume takes the Pod's fsGroup; hostPath does not.
              (when (and (equal kind "local") (pod-fs-group pod))
                (apply-volume-fs-group path (pod-fs-group pod) :readonly claim-readonly
                                       :policy (and context (gethash "fsGroupChangePolicy" context))))
              (values path claim-readonly)))))))
