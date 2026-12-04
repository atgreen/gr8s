;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Pull images in the background, so a slow registry holds up only the containers
;;;; waiting for that image and never reconciliation of other Pods on the node. A
;;;; container waits while its image arrives; a failed pull is reported as a kubelet
;;;; reports it and retried after a backoff, without consuming a container attempt.

(in-package #:gr8s.kubelet)

(defparameter +image-pull-backoff-seconds+ 10
  "How long the first failed pull of an image is reported before another is attempted: the
kubelet's initial image pull back-off.")

(defparameter +image-pull-max-backoff-seconds+ 300
  "The longest image pull back-off: as the kubelet's, each failure in a row doubles it up to this.")

(defstruct image-pull-job
  "Track the one background pull of an image: :pulling, :done or :failed.
REPORTED holds the containers already told of its failure, which then see a back-off.
WAITING holds the containers that waited for this pull: under pull policy Always each may
start on it once, and a later start pulls again. PRIOR-BACKOFF is the back-off of the failed
pull it retries, BACKOFF its own once it has failed."
  (state :pulling) message finished-at thread (reported (make-hash-table :test #'equal))
  (waiting (make-hash-table :test #'equal)) prior-backoff backoff)

(defun next-image-pull-backoff (prior)
  "Return the back-off after a failed pull that retried one backed off for PRIOR seconds
(NIL for a first failure).
As the kubelet's flowcontrol back-off: 10s, then doubling to 300s."
  (if prior
      (min +image-pull-max-backoff-seconds+ (* 2 prior))
      +image-pull-backoff-seconds+))

(defun retried-image-pull-backoff (previous now)
  "Return the back-off a new pull replacing PREVIOUS at NOW continues from, or NIL to start afresh.
Only a failed pull carries its back-off on. A success resets it, and so, as the kubelet's back-off
forgets an entry idle for twice the maximum, does a failure older than 600s."
  (when (and previous (eq :failed (image-pull-job-state previous)) (image-pull-job-backoff previous)
             (< (- now (image-pull-job-finished-at previous)) (* 2 +image-pull-max-backoff-seconds+)))
    (image-pull-job-backoff previous)))

(defvar *serialize-image-pulls* t
  "Pull one image at a time, as the kubelet's serializeImagePulls, which defaults to true.")

(defvar *max-parallel-image-pulls* nil
  "When pulls aren't serialized, the most that run at once, as the kubelet's maxParallelImagePulls;
NIL for no limit.")

(defun image-pull-limit ()
  "Return how many image pulls may run at once, or NIL for no limit (KEP-3673)."
  (if *serialize-image-pulls* 1 *max-parallel-image-pulls*))

(defstruct image-pull-manager
  "Own one runtime's background image pulls by image name."
  (jobs (make-hash-table :test #'equal))
  (lock (bt:make-lock "native image pulls"))
  ;; Admits at most the configured number of pulls at once; made when the first pull starts.
  (slots nil))

(defun image-pull-slots (manager)
  "Return MANAGER's semaphore admitting concurrent pulls, or NIL when they're unlimited.
The caller holds MANAGER's lock, as ensure-container-image does around start-image-pull."
  (or (image-pull-manager-slots manager)
      (let ((limit (image-pull-limit)))
        (when limit
          (setf (image-pull-manager-slots manager)
                (bt:make-semaphore :name "image pull slots" :count limit))))))

(defun prepare-image-mirror-host (runtime image)
  "Install IMAGE's containerd hosts.toml just before PullImage. A runtime with
no managed mirror fields retains the previous external-containerd behavior."
  (let ((directory
          (gr8s.runtime.containerd::containerd-runtime-registry-host-config-directory runtime))
        (port (gr8s.runtime.containerd::containerd-runtime-image-mirror-port runtime)))
    (when (and directory port)
      (let* ((repository (image-repository image))
             (slash (position #\/ repository))
             (host (if slash (subseq repository 0 slash) repository)))
        (gr8s.image-distribution::ensure-containerd-registry-host-config
         directory host port)))))

(defun start-image-pull (runtime manager image credentials &optional requester)
  "Replace the pull record of IMAGE and CREDENTIALS with a running background pull, which
REQUESTER, the container asking, waits for."
  (let* ((key (image-pull-job-key image credentials)) (clock *container-lifecycle-clock*)
         (job (make-image-pull-job
               :prior-backoff (retried-image-pull-backoff
                               (gethash key (image-pull-manager-jobs manager)) (funcall clock))))
         ;; Read the limit here: the pull thread doesn't see this thread's bindings.
         (slots (image-pull-slots manager)))
    (setf (gethash requester (image-pull-job-waiting job)) t)
    (setf (gethash key (image-pull-manager-jobs manager)) job
          (image-pull-job-thread job)
          (bt:make-thread
           (lambda ()
             (handler-case
                 (progn
                   ;; A pull waiting for a slot stays Pulling, as a kubelet's queued pull does.
                   (progn
                     (when slots (bt:wait-on-semaphore slots))
                     (unwind-protect
                          (progn
                            (prepare-image-mirror-host runtime image)
                            (pull-image-with-credentials (containerd-runtime-socket-path runtime) image credentials))
                       (when slots (bt:signal-semaphore slots))))
                   (bt:with-lock-held ((image-pull-manager-lock manager))
                     (setf (image-pull-job-state job) :done
                           (image-pull-job-finished-at job) (funcall clock))))
               (error (condition)
                 (bt:with-lock-held ((image-pull-manager-lock manager))
                   (setf (image-pull-job-state job) :failed
                         (image-pull-job-message job) (princ-to-string condition)
                         (image-pull-job-backoff job) (next-image-pull-backoff (image-pull-job-prior-backoff job))
                         (image-pull-job-finished-at job) (funcall clock))))))
           :name (format nil "image pull ~A" image)))
    job))

(defun default-image-pull-policy (image)
  "Return the pull policy SetDefaults_Container gives IMAGE: Always when its tag is latest,
which an image naming neither a tag nor a digest has (parsers.ParseImageName), else IfNotPresent."
  (let* ((at (position #\@ image))
         (name (if at (subseq image 0 at) image))
         (slash (position #\/ name :from-end t))
         (colon (position #\: name :start (if slash (1+ slash) 0)))
         (tag (and colon (subseq name (1+ colon)))))
    (if (or (equal tag "latest") (and (null tag) (null at))) "Always" "IfNotPresent")))

(defun ensure-container-image (runtime image policy &optional (credentials (constantly nil)) requester)
  "Return once IMAGE may be used under pull POLICY, or signal why its container must wait.
CREDENTIALS is called for the registry credentials only if a pull is needed. A failed pull is
reported to REQUESTER, its container, as ErrImagePull once and then as ImagePullBackOff until
the next pull, as a kubelet reports it. Under pull policy Always each start pulls, as the
kubelet re-resolves the tag on every container start: a finished pull satisfies only the
containers that waited for it, each once."
  (let ((socket (containerd-runtime-socket-path runtime)))
    (when (or (equal policy "Never")
              (and (equal policy "IfNotPresent") (cri-image-present-p socket image)))
      (when (and (equal policy "Never") (not (cri-image-present-p socket image)))
        (error 'gr8s.runtime:container-image-never-pull
               :message (format nil "Container image ~S is not present with pull policy of Never" image)))
      (return-from ensure-container-image t))
    (let ((manager (containerd-runtime-images runtime)) (now (funcall *container-lifecycle-clock*))
          (credentials (funcall credentials)))
      (bt:with-lock-held ((image-pull-manager-lock manager))
        (let* ((job (gethash (image-pull-job-key image credentials) (image-pull-manager-jobs manager)))
               (age (and job (image-pull-job-finished-at job) (- now (image-pull-job-finished-at job)))))
          (cond
            ((null job) (start-image-pull runtime manager image credentials requester))
            ((eq :pulling (image-pull-job-state job))
             (setf (gethash requester (image-pull-job-waiting job)) t))
            ((eq :done (image-pull-job-state job))
             ;; The pull runs in the background, so the container that asked for it starts on
             ;; a later pass; that start, and its siblings' that waited too, use this pull.
             (when (or (equal policy "IfNotPresent") (remhash requester (image-pull-job-waiting job)))
               (return-from ensure-container-image t))
             (start-image-pull runtime manager image credentials requester))
            ((< age (image-pull-job-backoff job))
             (let ((reported (and requester (gethash requester (image-pull-job-reported job)))))
               (when requester (setf (gethash requester (image-pull-job-reported job)) t))
               (if reported
                   (error 'gr8s.runtime:container-image-pull-backoff
                          :image image
                          :message (format nil "Back-off pulling image ~S: ErrImagePull: ~A"
                                           image (image-pull-job-message job)))
                   (error 'container-image-pull-error :image image :message (image-pull-job-message job)))))
            (t (start-image-pull runtime manager image credentials requester)))))
      (error 'container-image-pending :message (format nil "Pulling image ~S" image)))))


;;; Image garbage collection (KEP-4210)

(defvar *image-gc-high-threshold* 85
  "Image filesystem use, in percent, at which unused images are removed, as imageGCHighThresholdPercent.")

(defvar *image-gc-low-threshold* 80
  "Image filesystem use, in percent, that collection frees down to, as imageGCLowThresholdPercent.")

(defvar *image-minimum-gc-age* 120
  "Seconds an image is kept after it is first seen, however unused, as imageMinimumGCAge.")

(defvar *image-maximum-gc-age* 0
  "Seconds an image may go unused before it is removed regardless of disk use, as
imageMaximumGCAge; 0 never removes an image for age alone.")

(defvar *image-gc-records* (make-hash-table :test #'equal)
  "Image ID -> (first-seen . last-used), in Unix seconds, as the kubelet's image manager tracks them.")

(defvar *image-gc-last-run* 0
  "When image garbage collection last ran, in Unix seconds.")

(defun plan-image-garbage-collection (images in-use now &key used capacity (records *image-gc-records*))
  "Return the IDs of IMAGES (id size pinned) to remove at NOW, as the kubelet's image manager decides:
an image IN-USE by a container, pinned, or first seen less than *IMAGE-MINIMUM-GC-AGE* ago is kept;
of the rest, those unused for longer than *IMAGE-MAXIMUM-GC-AGE* go, and while USED bytes of
CAPACITY are at or over the high threshold, the least recently used go until enough is freed to
reach the low threshold. RECORDS remembers when each image was first seen and last used."
  (dolist (image images)
    (let ((record (or (gethash (first image) records) (setf (gethash (first image) records) (cons now now)))))
      (when (member (first image) in-use :test #'equal) (setf (cdr record) now))))
  (loop for id being the hash-keys of records
        unless (find id images :key #'first :test #'equal) collect id into gone
        finally (dolist (id gone) (remhash id records)))
  (let* ((candidates (sort (loop for (id size pinned) in images
                                 for (first-seen . last-used) = (gethash id records)
                                 unless (or pinned (member id in-use :test #'equal)
                                            (< (- now first-seen) *image-minimum-gc-age*))
                                   collect (list id size last-used))
                           #'< :key #'third))
         (aged (when (plusp *image-maximum-gc-age*)
                 (loop for (id nil last-used) in candidates
                       when (> (- now last-used) *image-maximum-gc-age*) collect id)))
         (remove aged))
    (when (and used capacity (plusp capacity) (>= (* 100 used) (* *image-gc-high-threshold* capacity)))
      (let ((to-free (- used (floor (* *image-gc-low-threshold* capacity) 100)))
            (freed (loop for (id size) in candidates when (member id aged :test #'equal) sum size)))
        (loop for (id size) in candidates
              while (< freed to-free)
              unless (member id remove :test #'equal)
                do (push id remove) (incf freed size))))
    remove))

(defun collect-unused-images (runtime &key (now (- (get-universal-time) 2208988800)) force)
  "Remove the images PLAN-IMAGE-GARBAGE-COLLECTION picks on RUNTIME's node, at most every five
minutes unless FORCE, as the kubelet's image manager runs. Returns how many were removed."
  (when (and (typep runtime 'gr8s.runtime.containerd:containerd-runtime)
             (or force (>= (- now *image-gc-last-run*) 300)))
    (setf *image-gc-last-run* now)
    (let* ((socket (containerd-runtime-socket-path runtime))
           (images (gr8s.runtime.containerd::cri-list-images socket))
           (in-use (remove nil (mapcar #'gr8s.runtime.containerd::cri-container-summary-image-ref
                                       (gr8s.runtime.containerd::cri-list-containers socket)))))
      (multiple-value-bind (used mountpoint) (ignore-errors (gr8s.runtime.containerd::cri-image-fs-usage socket))
        (let ((removed 0))
          (dolist (id (plan-image-garbage-collection
                       images in-use now :used used
                       :capacity (and (stringp mountpoint) (plusp (length mountpoint))
                                      (gr8s.resources::filesystem-capacity-bytes mountpoint))))
            (handler-case (progn (gr8s.runtime.containerd::cri-remove-image socket id) (incf removed))
              (error (condition)
                (format *error-output* "gr8s image garbage collection: removing ~A: ~A~%" id condition))))
          removed)))))
