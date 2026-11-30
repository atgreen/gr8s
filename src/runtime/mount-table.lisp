;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Tell network filesystems from local ones by the kernel's mount table alone.
;;;;
;;;; A stat, statvfs or readdir on a hard-mounted NFS share whose server stops
;;;; answering sleeps in the kernel where no signal reaches it. SBCL stops the
;;;; world for a collection by signalling every thread and waiting for each to
;;;; answer, so one thread asleep that way holds every other thread still at the
;;;; next GC, for as long as the server takes (podster-jelr). Code that measures or
;;;; walks a Pod's volumes asks here first and leaves a network filesystem alone.
;;;; Reading /proc/self/mountinfo never touches a mount's server.

(in-package #:gr8s.runtime)

(defparameter +network-filesystem-types+
  '("nfs" "nfs4" "cifs" "smb3" "smbfs" "ncpfs" "9p" "afs" "ceph" "glusterfs" "lustre"
    "gpfs" "beegfs" "orangefs" "pvfs2" "gfs2" "ocfs2" "davfs")
  "Filesystem types whose operations wait on a server, or a cluster's lock manager.")

(defun network-filesystem-type-p (type)
  "Return whether a filesystem of TYPE, as mountinfo names it, waits on another machine.
Every FUSE filesystem counts: its server is a process that can stop answering the same way."
  (or (member type +network-filesystem-types+ :test #'string=)
      (string= type "fuse")
      (uiop:string-prefix-p "fuse." type)))

(defun decode-mount-table-path (encoded)
  "Decode the octal escapes the kernel writes in a mountinfo pathname."
  (cl-ppcre:regex-replace-all
   "\\\\([0-7]{3})" encoded
   (lambda (match code) (declare (ignore match)) (string (code-char (parse-integer code :radix 8))))
   :simple-calls t))

(defun parse-mount-table (text)
  "Return the (MOUNT-POINT . TYPE) of each mount in mountinfo TEXT, in its order."
  (loop for line in (uiop:split-string text :separator '(#\Newline))
        for fields = (uiop:split-string line :separator '(#\Space))
        for separator = (position "-" fields :test #'string=)
        when (and separator (> separator 4) (< (1+ separator) (length fields)))
          collect (cons (decode-mount-table-path (nth 4 fields)) (nth (1+ separator) fields))))

(defun read-mount-table (&optional (path #P"/proc/self/mountinfo"))
  "Return this process's mounts as PARSE-MOUNT-TABLE does, or NIL when PATH can't be read."
  (parse-mount-table (or (ignore-errors (uiop:read-file-string path)) "")))

(defun path-on-network-filesystem-p (path mount-table)
  "Return whether the deepest mount in MOUNT-TABLE holding absolute PATH is a network
filesystem. PATH is matched as written, so nothing on the filesystem is consulted. Of
mounts stacked on one point, the later is the one visible."
  (let ((path (if (string= path "/") path (string-right-trim "/" path)))
        (best nil) (best-length -1))
    (loop for (mount-point . type) in mount-table
          when (and (>= (length mount-point) best-length)
                    (or (string= mount-point "/") (string= mount-point path)
                        (uiop:string-prefix-p (concatenate 'string mount-point "/") path)))
            do (setf best type best-length (length mount-point)))
    (and best (network-filesystem-type-p best) t)))
