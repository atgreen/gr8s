;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Give Nodes a revision for every change clients can see, and a bounded event
;;;; journal to watch them by. Node records live outside the durable resource store,
;;;; and their revisions come from the Pod revision counter, which already covers
;;;; Node writes. The journal is memory-only: resuming from before it ends the watch
;;;; with a 410 Gone event, which Kubernetes clients answer by relisting.

(in-package #:gr8s.apiserver)

(defparameter *node-watch-journal-limit* 4096
  "The most Node events kept for resuming watches, however recent.")

(defparameter +node-watch-journal-minimum+ 1024
  "Keep this many Node events however old, for a cluster too quiet to fill the time window.")

(defparameter *node-watch-journal-bytes* (* 16 1024 1024)
  "The most memory, by APPROXIMATE-HEAP-BYTES, that the Node events may hold in all.")

(defparameter +node-selector-field-paths+ '("metadata.name" "spec.unschedulable")
  "The Node fields clients may name in field selectors.")

(defun next-node-revision-unlocked (store node)
  "Allocate a revision above NODE's own, which a fresh store's counter can trail."
  (let ((current (parse-integer (node-record-resource-version node))))
    (loop for revision = (next-pod-revision-unlocked store)
          when (> revision current) return revision)))

(defun record-node-watch-event-unlocked (store revision old new)
  "Append one transition to the journal, compacting what has fallen out of its retention."
  (unless (pod-store-watch-journal-p store)
    (setf (pod-store-node-watch-floor store) revision)
    (return-from record-node-watch-event-unlocked nil))
  (let ((journal (record-revision-journal-event (pod-store-node-watch-journal store) revision old new nil)))
    (setf (pod-store-node-watch-journal store) journal)
    (multiple-value-bind (retained length floor bytes)
        (trim-revision-journal journal
                               (incf (pod-store-node-watch-journal-length store))
                               (incf (pod-store-node-watch-journal-bytes store) (fifth (first journal)))
                               *node-watch-journal-limit* +node-watch-journal-minimum+
                               *node-watch-journal-bytes*)
      (when retained
        (setf (pod-store-node-watch-floor store) floor
              (pod-store-node-watch-journal store) retained
              (pod-store-node-watch-journal-length store) length
              (pod-store-node-watch-journal-bytes store) bytes)))))

(defun publish-node-change-unlocked (store old node)
  "Persist NODE at a fresh revision and journal it, unless its API view still equals OLD.
OLD is NODE's view before the change, or NIL when NODE is new. Heartbeats change nothing a
client can see, so they cost neither a revision nor an event."
  (stage-node-write store (node-record-name node))
  (stage-node-journal store)
  (let ((new (node-api-object node)))
    (unless (and old (workload-equal-p old new))
      (let ((revision (next-node-revision-unlocked store node)))
        (setf (node-record-resource-version node) (write-to-string revision)
              (gethash "resourceVersion" (gethash "metadata" new)) (write-to-string revision))
        (persist-node store node)
        (record-node-watch-event-unlocked store revision old new)
        (note-node-state-change store node)))
    node))

(defun remove-node-unlocked (store node)
  "Forget NODE durably and journal its final API view as a deletion at a fresh revision."
  (stage-node-write store (node-record-name node))
  (stage-node-journal store)
  (let ((old (node-api-object node))
        (path (node-path store node)))
    (unless (gr8s.store::pod-stage-active-p store)
      (when (probe-file path) (delete-file path)))
    (remhash (node-record-name node) (pod-store-nodes store))
    (record-node-watch-event-unlocked store (next-node-revision-unlocked store node) old nil)
    (note-node-desired-change store (node-record-name node))))

(defun check-node-watch-revision-unlocked (store revision)
  "Reject REVISION when its later events are gone or have not yet been issued."
  (when (< revision (pod-store-node-watch-floor store))
    (core-resource-error 410 "Expired" "too old resource version: ~D (~D)"
                         revision (pod-store-node-watch-floor store)))
  (when (> revision (pod-store-pod-revision store))
    (gr8s.resources::resource-version-too-large-error revision (pod-store-pod-revision store))))

(defun node-selection-predicate (labels fields)
  "Return a test for Node API views matching the LABELS and FIELDS selectors."
  (let ((label-test (core-selector-predicate labels))
        (field-test (core-selector-predicate fields :fields t :field-paths +node-selector-field-paths+)))
    (lambda (object)
      (and (hash-table-p object) (funcall label-test object) (funcall field-test object)))))

(defun node-list-page (store labels fields &optional resource-version match &key limit continuation)
  "Return the revision and current API views of the Nodes selected, read as one view. With LIMIT,
return at most that many, with a continue token resuming after the last one, as Pod lists page
(KEP-365): Nodes are kept only as they are now, so a later page shows them as they are then. A
CONTINUATION whose revision the Node journal no longer reaches gets 410 Expired with a fresh token."
  (let ((matches (node-selection-predicate labels fields))
        (requested (unless (member resource-version '(nil "" "0") :test #'equal)
                     (parse-integer resource-version)))
        (token (and (plusp (length (or continuation "")))
                    (gr8s.resources::decode-template-token store continuation nil (or labels "") (or fields "") "nodes"))))
    (when (and token requested)
      (core-resource-error 400 "BadRequest" "specifying resource version is not allowed when using continue"))
    (with-store-lock (store)
      (when requested (check-node-watch-revision-unlocked store requested))
      (let* ((current (pod-store-pod-revision store))
             (last-key (and token (gethash "lastKey" token)))
             (revision (cond (token (gethash "revision" token))
                             ((and requested (not (equal match "NotOlderThan"))) requested)
                             (t current))))
        (when (and token (or (> revision current) (< revision (pod-store-node-watch-floor store))
                             (> (- (funcall gr8s.resources::*podtemplate-clock*) (gethash "issuedAt" token))
                                gr8s.resources::*podtemplate-history-seconds*)))
          (core-resource-error 410 "Expired"
                               "The provided continue parameter is too old; continue from this token: ~A"
                               (gr8s.resources::encode-template-token store nil (or labels "") (or fields "")
                                                                      current last-key "nodes")))
        (let* ((wanted (and limit (plusp limit) (gr8s.store:pod-store-template-token-key store) limit))
               (views (loop for node in (sort (loop for node being the hash-values of (pod-store-nodes store)
                                                    unless (and last-key (string<= (node-record-name node) last-key))
                                                      collect node)
                                              #'string< :key #'node-record-name)
                            for view = (node-api-object node)
                            when (funcall matches view) collect view))
               (page (if (and wanted (> (length views) wanted)) (subseq views 0 wanted) views))
               (metadata (core-object "resourceVersion" (write-to-string revision))))
          (when (and (< (length page) (length views)) (member labels '(nil "") :test #'equal)
                     (member fields '(nil "") :test #'equal))
            (setf (gethash "remainingItemCount" metadata) (- (length views) (length page))))
          (when (< (length page) (length views))
            (setf (gethash "continue" metadata)
                  (gr8s.resources::encode-template-token store nil (or labels "") (or fields "") revision
                                                         (gethash "name" (gethash "metadata" (car (last page))))
                                                         "nodes")))
          (core-object "apiVersion" "v1" "kind" "NodeList" "metadata" metadata
                       "items" (coerce page 'vector)))))))

(defun node-watch-events (store labels fields revision)
  "Read matching events after REVISION, oldest first, with the current watermark."
  ;; Commits replace the journal's head in one word, so an idle watch can skip the lock.
  ;; REVISION stays put: the counter can pass an event that is not yet in the journal.
  (let ((newest (first (pod-store-node-watch-journal store))))
    (when (and (<= (pod-store-node-watch-floor store) revision (pod-store-pod-revision store))
               (or (null newest) (<= (first newest) revision)))
      (return-from node-watch-events (values nil revision))))
  (let ((matches (node-selection-predicate labels fields)))
    (with-store-lock (store)
      (check-node-watch-revision-unlocked store revision)
      (values (revision-journal-events (pod-store-node-watch-journal store) revision matches)
              (pod-store-pod-revision store)))))

(defun node-watch-response (store)
  "Serve a Kubernetes JSON watch stream for Nodes."
  (podtemplate-watch-response
   store nil "nodes"
   :page-reader (lambda (labels fields resource-version match)
                  (node-list-page store labels fields resource-version match))
   :event-reader (lambda (labels fields revision)
                   (node-watch-events store labels fields revision))
   :bookmark-kind "Node" :bookmark-api-version "v1"))

(defun delete-node-collection-response (store)
  "Delete the selected Nodes, revoking the certificates of agents' Nodes first (see
   DELETE-NODE-RESPONSE)."
  (let* ((labels (or (hunchentoot:parameter "labelSelector") ""))
         (fields (or (hunchentoot:parameter "fieldSelector") ""))
         (matches (node-selection-predicate labels fields))
         (dry-run (core-resource-dry-run-p))
         (chosen (with-store-lock (store)
                   (remove-if-not (lambda (node) (funcall matches (node-api-object node)))
                                  (loop for node being the hash-values of (pod-store-nodes store)
                                        collect node)))))
    (unless dry-run
      (gr8s.resources::revoke-deleted-agent-nodes store chosen))
    (json-response
     (with-store-lock (store)
       ;; Delete what was chosen and revoked, as it is now; a Node created since
       ;; under a chosen name (another identity) is left alone.
       (let* ((selected (sort (loop for node in chosen
                                    for current = (gethash (node-record-name node) (pod-store-nodes store))
                                    when (and current (equal (node-record-id current) (node-record-id node)))
                                      collect current)
                              #'string< :key #'node-record-name))
              (views (mapcar #'node-api-object selected)))
         (unless dry-run
           (dolist (node selected) (remove-node-unlocked store node)))
         (core-object "apiVersion" "v1" "kind" "NodeList"
                      "metadata" (core-object "resourceVersion" (write-to-string (pod-store-pod-revision store)))
                      "items" (coerce views 'vector)))))))
