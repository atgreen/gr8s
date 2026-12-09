;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; The container runtime binaries gr8s ships inside its own image, and how they
;;;; reach the filesystem at run time.
;;;;
;;;; gr8s is distributed as a single executable, so the containerd/runc/CNI
;;;; binaries it needs are embedded in the image (*embedded-runtime-assets*) and
;;;; written out at startup onto a private tmpfs -- nosuid and nodev, but mounted
;;;; so its files may be executed. Containerd execs the CNI plugin on every sandbox
;;;; add and delete, and the plugin only relays the request to this process's agent
;;;; socket, so it is gr8s-cni, a small static relay shipped among the assets, not
;;;; this image (podster-49v7). Everything here is Linux-only.

(in-package #:gr8s.runtime)

(defparameter +runtime-asset-names+
  '("containerd" "containerd-shim-runc-v2" "runc"
    "bridge" "host-local" "loopback" "firewall" "gr8s-cni"))

(defparameter +cni-relay-asset-name+ "gr8s-cni"
  "The runtime asset that containerd runs as the gr8s CNI plugin.")

(defstruct runtime-asset
  name
  octets)

(defvar *embedded-runtime-assets* nil)

(defvar *embedded-image-archives* nil
  "The container image archives this image carries, as RUNTIME-ASSETs: pause, which every
Pod's sandbox needs, imported into containerd before any Pod starts so no node fetches
it (podster-dp04). Unlike the runtime assets, they are imported, never executed.")

#+linux
(sb-alien:define-alien-routine ("mount" %linux-mount) sb-alien:int
  (source sb-alien:c-string)
  (target sb-alien:c-string)
  (filesystem-type sb-alien:c-string)
  (mount-flags sb-alien:unsigned-long)
  (data sb-alien:c-string))

#+linux
(sb-alien:define-alien-routine ("umount2" %linux-umount) sb-alien:int
  (target sb-alien:c-string)
  (flags sb-alien:int))

(defun read-file-octets (path)
  "Return the entire contents of PATH as a freshly allocated (unsigned-byte 8)
   vector."
  (with-open-file (stream path :direction :input
                                :element-type '(unsigned-byte 8))
    (let ((octets (make-array (file-length stream)
                              :element-type '(unsigned-byte 8))))
      (read-sequence octets stream)
      octets)))

(defun load-runtime-assets (directory)
  "Read every runtime asset named in +runtime-asset-names+ from DIRECTORY's bin/
   subdirectory, returning them as a list of RUNTIME-ASSET. Signals an error
   naming the first missing file."
  (let ((root (uiop:ensure-directory-pathname directory)))
    (loop for name in +runtime-asset-names+
          for path = (merge-pathnames (format nil "bin/~A" name) root)
          unless (probe-file path)
            do (error "missing runtime asset: ~A" path)
          collect (make-runtime-asset
                   :name name
                   :octets (read-file-octets path)))))

(defun write-runtime-asset (asset directory)
  "Write ASSET's bytes to a file of its name under DIRECTORY (creating parents),
   make it executable (0755), and return its path. An existing file is
   overwritten."
  (let ((path (merge-pathnames
               (runtime-asset-name asset)
               (uiop:ensure-directory-pathname directory))))
    (ensure-directories-exist path)
    (with-open-file (stream path
                            :direction :output
                            :element-type '(unsigned-byte 8)
                            :if-exists :supersede
                            :if-does-not-exist :create)
      (write-sequence (runtime-asset-octets asset) stream))
    (sb-posix:chmod path #o755)
    path))

(defun materialize-runtime-assets (assets directory)
  "Write every asset in ASSETS to DIRECTORY (see write-runtime-asset) and return
   their paths."
  (mapcar (lambda (asset)
            (write-runtime-asset asset directory))
          assets))

(defun filesystem-mounted-at-p (directory filesystem
                                &key (mount-info (uiop:read-file-string #P"/proc/thread-self/mountinfo")))
  "True when DIRECTORY is itself a mount point carrying a FILESYSTEM-type
   filesystem, read from MOUNT-INFO (the thread's /proc mountinfo by default). The
   directory's real path is matched against the mountinfo mount-point field, with
   its special characters octal-escaped as the kernel writes them."
  (let* ((target (string-right-trim "/" (namestring (truename directory))))
         (encoded
           (with-output-to-string (stream)
             (loop for character across target
                   do (case character
                        (#\Space (write-string "\\040" stream))
                        (#\Tab (write-string "\\011" stream))
                        (#\Newline (write-string "\\012" stream))
                        (#\\ (write-string "\\134" stream))
                        (otherwise (write-char character stream)))))))
    (loop for line in (uiop:split-string mount-info :separator '(#\Newline))
          for fields = (uiop:split-string line :separator '(#\Space))
          for separator = (position "-" fields :test #'string=)
          thereis (and separator (>= (length fields) (+ separator 3))
                       (string= encoded (nth 4 fields))
                       (string= filesystem (nth (1+ separator) fields))))))

(defun mount-runtime-tmpfs (directory)
  "Mount a fresh 128 MiB tmpfs for the runtime assets at DIRECTORY (MS_NOSUID |
   MS_NODEV; executable mappings allowed). Signals an error with the errno string
   on failure, and signals on a non-Linux build."
  #+linux
  (let ((target (namestring (uiop:ensure-directory-pathname directory))))
    (ensure-directories-exist (merge-pathnames ".mount-point" target))
    ;; MS_NOSUID | MS_NODEV. Executable mappings are intentionally allowed.
    (unless (zerop (%linux-mount "gr8s-runtime" target "tmpfs" #x6
                                "mode=0755,size=128m"))
      (error "could not mount the gr8s runtime tmpfs at ~A: ~A"
             target (sb-int:strerror (sb-alien:get-errno)))))
  #-linux
  (error "embedded runtime assets require Linux"))

(defun unmount-runtime-tmpfs (directory)
  "Unmount the runtime tmpfs at DIRECTORY, signaling an error with the errno
   string on failure. Does nothing on a non-Linux build."
  #+linux
  (let ((target (namestring (uiop:ensure-directory-pathname directory))))
    (unless (zerop (%linux-umount target 0))
      (error "could not unmount the gr8s runtime tmpfs at ~A: ~A"
             target (sb-int:strerror (sb-alien:get-errno)))))
  #-linux
  (declare (ignore directory)))

(defun runtime-asset-paths (assets directory)
  "Return an alist mapping each asset's name to the path it has (or would have)
   under DIRECTORY, without touching the filesystem."
  (mapcar (lambda (asset)
            (cons (runtime-asset-name asset)
                  (merge-pathnames
                   (runtime-asset-name asset)
                   (uiop:ensure-directory-pathname directory))))
          assets))

(defun current-native-executable ()
  "Return the path of the running executable (/proc/self/exe). Signals an error on
   a non-Linux build."
  #+linux (truename #P"/proc/self/exe")
  #-linux (error "the gr8s CNI executable requires Linux"))

(defun install-cni-executable-link (directory executable)
  "Create a symlink named \"gr8s\" under DIRECTORY pointing at EXECUTABLE's real
   path, replacing any existing one, and return the link's path."
  (let ((link (merge-pathnames
               "gr8s"
               (uiop:ensure-directory-pathname directory)))
        (target (truename executable)))
    (ignore-errors (delete-file link))
    (sb-posix:symlink (namestring target) (namestring link))
    link))

(defun call-with-runtime-assets
    (assets directory function
     &key (mounter #'mount-runtime-tmpfs)
          (unmounter #'unmount-runtime-tmpfs)
          (cni-executable (current-native-executable)))
  "Mount a runtime tmpfs at DIRECTORY, write ASSETS into it, install the CNI
   plugin link, then call FUNCTION with the asset name->path alist, unmounting and
   cleaning up on exit. The CNI link points at the gr8s-cni relay when ASSETS carry
   it, and otherwise at CNI-EXECUTABLE, which answers as a plugin itself. MOUNTER,
   UNMOUNTER, and CNI-EXECUTABLE are injectable for testing."
  (let ((root (uiop:ensure-directory-pathname directory)))
    (ensure-directories-exist (merge-pathnames ".mount-point" root))
    (funcall mounter root)
    (unwind-protect
         (let ((paths (runtime-asset-paths assets root)))
           (materialize-runtime-assets assets root)
           (install-cni-executable-link
            root (or (cdr (assoc +cni-relay-asset-name+ paths :test #'string=))
                     cni-executable))
           (funcall function paths))
      (funcall unmounter root))))

(defun embed-runtime-assets (directory)
  "Load the runtime assets from DIRECTORY into *embedded-runtime-assets*, so this
   image carries them, and return the loaded assets."
  (setf *embedded-runtime-assets* (load-runtime-assets directory)))

(defun embed-image-archives (directory)
  "Load DIRECTORY's image archives (*.tar) into *embedded-image-archives*, so this
image carries them, and return them. A DIRECTORY that is missing carries none."
  (setf *embedded-image-archives*
        (loop for path in (sort (remove-if-not (lambda (path) (equalp "tar" (pathname-type path)))
                                               (ignore-errors (uiop:directory-files
                                                               (uiop:ensure-directory-pathname directory))))
                                #'string< :key #'namestring)
              collect (make-runtime-asset :name (file-namestring path) :octets (read-file-octets path)))))

(defun embedded-runtime-assets-p ()
  "True when this image was built with embedded runtime assets."
  (not (null *embedded-runtime-assets*)))
