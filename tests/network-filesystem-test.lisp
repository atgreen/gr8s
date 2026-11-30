;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Verify that gr8s tells network filesystems from local ones by the mount table
;;;; alone, and that the volume statistics and the emptyDir usage walk never stat or
;;;; walk one: a thread blocked on a dead server holds up every GC (podster-jelr).

(in-package #:gr8s/tests)

(def-suite network-filesystems :in gr8s)
(in-suite network-filesystems)

(defun mountinfo-line (id mount-point type &optional (source "server:/export"))
  "Return one /proc/self/mountinfo line mounting TYPE at MOUNT-POINT."
  (format nil "~D 1 0:~D / ~A rw,relatime shared:1 - ~A ~A rw" id id mount-point type source))

(defun mountinfo-text (&rest mounts)
  "Return mountinfo text for MOUNTS, (mount-point type) lists, after a local root."
  (format nil "~{~A~%~}"
          (cons (mountinfo-line 1 "/" "xfs" "/dev/vda1")
                (loop for (mount-point type) in mounts
                      for id from 2
                      collect (mountinfo-line id mount-point type)))))

(test network-filesystem-types-are-known
  (dolist (type '("nfs" "nfs4" "cifs" "smb3" "ceph" "glusterfs" "9p" "fuse.sshfs" "fuse.glusterfs" "afs" "lustre"))
    (is (gr8s.runtime:network-filesystem-type-p type) "~A" type))
  (dolist (type '("ext4" "xfs" "btrfs" "tmpfs" "overlay" "proc" "sysfs" "cgroup2" "bpf" "hugetlbfs"))
    (is (not (gr8s.runtime:network-filesystem-type-p type)) "~A" type)))

(test mount-table-is-read-from-mountinfo-text
  (let ((table (gr8s.runtime:parse-mount-table
                (format nil "~A~%~A~%garbage~%"
                        (mountinfo-line 1 "/" "xfs" "/dev/vda1")
                        (mountinfo-line 2 "/var/lib/a\\040b" "nfs4")))))
    (is (equal '(("/" . "xfs") ("/var/lib/a b" . "nfs4")) table))))

(test the-deepest-mount-decides-whether-a-path-is-on-the-network
  (let ((table (gr8s.runtime:parse-mount-table
                (mountinfo-text '("/mnt/share" "nfs4") '("/mnt/share/scratch" "tmpfs") '("/srv/gluster" "fuse.glusterfs")))))
    (is (gr8s.runtime:path-on-network-filesystem-p "/mnt/share" table))
    (is (gr8s.runtime:path-on-network-filesystem-p "/mnt/share/" table))
    (is (gr8s.runtime:path-on-network-filesystem-p "/mnt/share/data/file" table))
    (is (gr8s.runtime:path-on-network-filesystem-p "/srv/gluster/x" table))
    (is (not (gr8s.runtime:path-on-network-filesystem-p "/mnt/shared/file" table)))
    (is (not (gr8s.runtime:path-on-network-filesystem-p "/mnt/share/scratch/file" table)))
    (is (not (gr8s.runtime:path-on-network-filesystem-p "/var/lib/gr8s" table)))))

(test volume-statistics-never-measure-a-network-filesystem
  ;; statvfs on a hung NFS server sleeps uninterruptibly, so the thread can't stop for GC.
  (let ((volumes (list (list "default" "data" "/"))))
    (is (search "persistentvolumeclaim=\"data\""
                (gr8s.kubelet::kubelet-volume-stats-text
                 volumes :mount-table (gr8s.runtime:parse-mount-table (mountinfo-text)))))
    (is (not (search "persistentvolumeclaim=\"data\""
                     (gr8s.kubelet::kubelet-volume-stats-text
                      volumes :mount-table (gr8s.runtime:parse-mount-table
                                            (format nil "~A~%" (mountinfo-line 1 "/" "nfs4")))))))))

(test empty-dir-usage-never-walks-into-another-filesystem
  (with-temporary-store (store path)
    (values store)
    (let* ((root (string-right-trim "/" (namestring (merge-pathnames "usage/" path))))
           (mounted (concatenate 'string root "/mounted")))
      (flet ((write-bytes (file count)
               (ensure-directories-exist file)
               (with-open-file (out file :direction :output :element-type '(unsigned-byte 8))
                 (write-sequence (make-array count :element-type '(unsigned-byte 8) :initial-element 0) out))))
        (write-bytes (concatenate 'string root "/own") 4096)
        (write-bytes (concatenate 'string mounted "/theirs") 65536))
      (is (<= (+ 4096 65536) (gr8s.runtime.containerd::directory-disk-bytes
                              root (gr8s.runtime:parse-mount-table (mountinfo-text)))))
      ;; As du -x does, a mount beneath the volume is someone else's usage, and isn't touched.
      (is (<= 4096 (gr8s.runtime.containerd::directory-disk-bytes
                    root (gr8s.runtime:parse-mount-table (mountinfo-text (list mounted "nfs4"))))
              (+ 4096 4096)))
      ;; A volume that is itself on a network filesystem isn't walked at all.
      (is (zerop (gr8s.runtime.containerd::directory-disk-bytes
                  root (gr8s.runtime:parse-mount-table (mountinfo-text (list root "nfs")))))))))
