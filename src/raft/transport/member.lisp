;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; The ag-gRPC transport + runtime driver for the Raft core (podster-c2d.3).
;;;; Each HA member runs a RaftTransport gRPC server and dials its peers; the
;;;; core's fire-and-forget SEND-FN enqueues onto a *per-peer* outbox so a slow
;;;; or dead peer never blocks delivery to the others or re-enters the state
;;;; machine. A per-member lock serializes all state-machine access (delivered
;;;; messages, the tick clock, client proposals); a tick thread drives the
;;;; election/heartbeat timers. Lost/failed deliveries are dropped -- Raft
;;;; recovers them via retries and heartbeats.
;;;;
;;;; Timers default to etcd-like values (heartbeat ~100ms, election ~1-2s) so
;;;; the cluster stays stable despite per-call gRPC latency on the order of tens
;;;; of milliseconds.
;;;;
;;;; Wire format: one Raft message per Deliver call. Artifact chunks use bounded
;;;; binary frames; ordinary messages use readable Lisp forms with entries flattened
;;;; to (index term command) triples and *read-eval* disabled on decode. Members
;;;; authenticate each message through mutual TLS before decoding it.

(in-package #:gr8s.raft.transport)

;;; ---------------------------------------------------------------------------
;;; Wire encoding.

(defun raft-lisp-message->octets (msg)
  "Encode the Raft message plist MSG to UTF-8 octets for one Deliver call: entries
   are flattened to (index term command) triples and the form is printed with
   *PRINT-READABLY*/*PRINT-CIRCLE*/*PRINT-PRETTY* bound off. MSG is not mutated."
  (let ((wire (copy-list msg)))
    (when (getf wire :entries)
      (setf (getf wire :entries)
            (mapcar (lambda (e) (list (raft-entry-index e) (raft-entry-term e) (raft-entry-command e)))
                    (getf wire :entries))))
    (with-standard-io-syntax
      (let ((*print-readably* nil) (*print-circle* nil) (*print-pretty* nil))
        (babel:string-to-octets (prin1-to-string wire) :encoding :utf-8)))))

(defun octets->raft-lisp-message (octets)
  "Decode OCTETS back into a Raft message plist, reading the form with *READ-EVAL*
   bound off and rebuilding RAFT-ENTRY structs from their triples. The inverse of
   RAFT-MESSAGE->OCTETS."
  (let* ((string (babel:octets-to-string (coerce octets '(vector (unsigned-byte 8)))
                                          :encoding :utf-8))
         (wire (with-standard-io-syntax (let ((*read-eval* nil)) (read-from-string string)))))
    (when (getf wire :entries)
      (setf (getf wire :entries)
            (mapcar (lambda (triple)
                      (make-raft-entry :index (first triple) :term (second triple)
                                       :command (third triple)))
                    (getf wire :entries))))
    wire))

(defparameter +raft-artifact-wire-magic+ #(71 82 56 83 67 75 48 49)) ; GR8SCK01
(defconstant +raft-artifact-wire-part-limit+ 65536)

(defun raft-wire-put-u32 (bytes offset value)
  (dotimes (i 4) (setf (aref bytes (+ offset i)) (ldb (byte 8 (* 8 (- 3 i))) value))))

(defun raft-wire-get-u32 (bytes offset)
  (loop for i below 4 for value = (aref bytes offset) then (+ (ash value 8) (aref bytes (+ offset i)))
        finally (return value)))

(defun raft-message->octets (message)
  "Use a bounded binary frame for artifact chunks; other messages keep their Lisp codec."
  (unless (and (eq :snapshot-chunk (getf message :type)) (eq :artifact-v1 (getf message :format)))
    (return-from raft-message->octets (raft-lisp-message->octets message)))
  (let* ((metadata (copy-list message)) (data (getf message :data))
         (envelope (or (getf message :artifact-envelope) #())))
    (remf metadata :data)
    (remf metadata :artifact-envelope)
    (let* ((header (raft-lisp-message->octets metadata))
           (h (length header)) (e (length envelope)) (d (length data)))
      (unless (and (<= 1 h +raft-artifact-wire-part-limit+)
                   (<= 0 e +raft-artifact-wire-part-limit+) (<= 1 d +raft-artifact-wire-part-limit+))
        (error "Artifact chunk exceeds binary frame limits"))
      (let ((bytes (make-array (+ 20 h e d) :element-type '(unsigned-byte 8))))
        (replace bytes +raft-artifact-wire-magic+)
        (raft-wire-put-u32 bytes 8 h)
        (raft-wire-put-u32 bytes 12 e)
        (raft-wire-put-u32 bytes 16 d)
        (replace bytes header :start1 20)
        (replace bytes envelope :start1 (+ 20 h))
        (replace bytes data :start1 (+ 20 h e))
        bytes))))

(defun octets->raft-message (octets)
  (let ((bytes (coerce octets '(vector (unsigned-byte 8)))))
    (unless (and (>= (length bytes) 8) (equalp +raft-artifact-wire-magic+ (subseq bytes 0 8)))
      (return-from octets->raft-message (octets->raft-lisp-message bytes)))
    (unless (>= (length bytes) 20) (error "Truncated artifact chunk frame"))
    (let ((h (raft-wire-get-u32 bytes 8)) (e (raft-wire-get-u32 bytes 12)) (d (raft-wire-get-u32 bytes 16)))
      (unless (and (<= 1 h +raft-artifact-wire-part-limit+) (<= 0 e +raft-artifact-wire-part-limit+)
                   (<= 1 d +raft-artifact-wire-part-limit+) (= (length bytes) (+ 20 h e d)))
        (error "Invalid artifact chunk frame lengths"))
      (let ((message (octets->raft-lisp-message (subseq bytes 20 (+ 20 h)))))
        (unless (and (eq :snapshot-chunk (getf message :type)) (eq :artifact-v1 (getf message :format))
                     (null (getf message :data)) (null (getf message :artifact-envelope)))
          (error "Invalid artifact chunk frame metadata"))
        (setf (getf message :data) (subseq bytes (+ 20 h e)))
        (when (plusp e) (setf (getf message :artifact-envelope) (subseq bytes (+ 20 h) (+ 20 h e))))
        message))))

;;; ---------------------------------------------------------------------------
;;; Per-peer delivery link: its own queue, thread, channel and stub.

(defstruct raft-peer-link
  id (host "") (port 0) (role :voter)
  ;; True unless this peer was given the cluster CA key: it is then sent log
  ;; entries it can store and return but not read (seal.lisp).
  (sealed nil)
  (lock (bt:make-lock "gr8s raft link"))
  (changed (bt:make-condition-variable :name "gr8s raft link changed"))
  (items '())
  ;; Published under LOCK before dequeue: registry GC must see sender-owned
  ;; snapshots even while their source callback has not opened the artifact.
  (active-items '())
  ;; Receipt telemetry is protected by LOCK; only current configured peers
  ;; are observed, after normal protocol dispatch under the member mutex.
  (received-messages 0) last-receive-ticks last-receive-term
  channel stub thread
  ;; Operation relay is synchronous and ordered per peer, independently of the
  ;; Raft replication outbox. A distinct HTTP/2 connection prevents a long exec
  ;; frame from delaying consensus heartbeats.
  (relay-lock (bt:make-lock "gr8s operation relay link"))
  relay-channel relay-stub)

;;; One round of leadership confirmation serves every read that was waiting when
;;; it began (read.lisp). ROUND numbers the round running or last finished.
(defstruct raft-read-gate
  (lock (bt:make-lock "gr8s raft read gate"))
  (changed (bt:make-condition-variable :name "gr8s raft read gate changed"))
  (round 0 :type fixnum)
  (running nil)
  (confirmed 0 :type fixnum)            ; the latest round a quorum confirmed
  (refusal nil)                         ; why the last unconfirmed round failed
  ;; A follower's connection to the leader. Only the thread driving a round uses it.
  channel stub leader)

(defstruct raft-member
  node
  (lock (bt:make-lock "gr8s raft node"))
  grpc-server (host "127.0.0.1") (port 0)
  (links (make-hash-table :test 'equal))      ; peer-id -> raft-peer-link
  (running nil) server-thread tick-thread renewal-thread
  ;; Optional leader-side Join handler (podster-c2d.10), a function of the
  ;; decoded JoinRequest returning a JoinResponse. Set by the cluster layer; when
  ;; unset the member rejects joins (accepted=false, no leader hint).
  (join-handler nil)
  ;; Installed after the node gRPC server starts. RelayOperation dispatches
  ;; incoming frames here; NIL on witnesses and transport-only tests.
  operation-server
  ;; Filesystem-only callbacks; retention runs under the member lock before WAL adoption.
  artifact-source-fn artifact-retain-fn snapshot-barrier-fn startup-check-fn (snapshot-barrier-pending nil)
  ;; Scoped, unpublished application-artifact roots. Protected by LOCK; each
  ;; owner has a distinct cell so identical concurrent references stay pinned.
  artifact-pins
  snapshot-directory snapshot-root snapshot-owner-fd snapshot-receiver
  (snapshot-max-bytes (* 16 1024 1024 1024))
  (read-gate (make-raft-read-gate))
  ;; This member's RAFT-CREDENTIALS. Only in-process tests run without any.
  credentials
  ;; A RAFT-SEAL-KEY on a member that holds the cluster CA key, else NIL.
  seal-key
  ;; Only a WAL opened through STORAGE-PATH belongs to this member.
  owned-storage)

(defun raft-member-close-owned-storage (member)
  (let ((storage (raft-member-owned-storage member)))
    (when storage
      (gr8s.raft:close-file-raft-storage storage)
      (setf (raft-member-owned-storage member) nil))))

(defun raft-link-enqueue (link message)
  "Append MESSAGE to LINK's outbox under its lock for its sender thread to
   encode and deliver. A new AppendEntries supersedes every older unsent one:
   each retry already contains the latest bounded batch from NEXT-INDEX, so
   retaining stale retries only duplicates large log payloads while a peer is
   unreachable. Other Raft messages retain their order. Fire-and-forget: never
   blocks on the peer."
  (bt:with-lock-held ((raft-peer-link-lock link))
    (when (member (getf message :type) '(:append-entries :install-snapshot))
      (setf (raft-peer-link-items link)
            (delete-if (lambda (item) (member (getf item :type) '(:append-entries :install-snapshot)))
                       (raft-peer-link-items link))))
    (setf (raft-peer-link-items link)
          (nconc (raft-peer-link-items link) (list message)))
    (bt:condition-notify (raft-peer-link-changed link))))

(defun raft-link-wait-batch (member link)
  "Block until LINK has outbound work or MEMBER stops, then drain its queued batch."
  (bt:with-lock-held ((raft-peer-link-lock link))
    (loop while (and (raft-member-running member)
                     (null (raft-peer-link-items link)))
          do (bt:condition-wait (raft-peer-link-changed link)
                                (raft-peer-link-lock link)))
    (when (raft-peer-link-active-items link)
      (error "Snapshot sender still owns its previous batch"))
    (setf (raft-peer-link-active-items link) (raft-peer-link-items link)
          (raft-peer-link-items link) nil)
    (raft-peer-link-active-items link)))

(defun raft-member-snapshot-messages-unlocked (member)
  "List queued and sender-owned snapshot roots while the caller owns MEMBER.
Lock order is member then link. Senders publish ownership before dequeue and
release it only after source lookup and delivery finish, including failures."
  (unless (sb-thread:holding-mutex-p (raft-member-lock member))
    (error "Snapshot root enumeration requires the member lock"))
  (let ((messages nil))
    (maphash (lambda (id link)
               (declare (ignore id))
               (bt:with-lock-held ((raft-peer-link-lock link))
                 (dolist (message (append (raft-peer-link-active-items link)
                                          (raft-peer-link-items link)))
                   (when (eq :install-snapshot (getf message :type))
                     (push message messages)))))
             (raft-member-links member))
    messages))

(defun raft-link-drop (link)
  "Tear down LINK's cached channel and stub (closing the channel, errors ignored) so
   the next send reopens them. Queued items are left in place."
  (ignore-errors (when (raft-peer-link-channel link) (ag-grpc:channel-close (raft-peer-link-channel link))))
  (setf (raft-peer-link-channel link) nil (raft-peer-link-stub link) nil))

(defun raft-link-drop-relay (link)
  "Close LINK's cached operation-relay connection so its next frame reconnects."
  (ignore-errors
    (when (raft-peer-link-relay-channel link)
      (ag-grpc:channel-close (raft-peer-link-relay-channel link))))
  (setf (raft-peer-link-relay-channel link) nil
        (raft-peer-link-relay-stub link) nil))

(defparameter *raft-snapshot-rpc-timeout* 2
  "Seconds a peer has to answer one message or one chunk of a snapshot.")

(defparameter *raft-artifact-completion-timeout* 300
  "Seconds a peer has to answer the last chunk of a snapshot, which it does only
after installing the snapshot. In a test VM a 90 MB snapshot took 30 seconds to
install. A leader that stops waiting never learns that the peer caught up: it
sends its next snapshot instead, and on a cluster that is taking writes the peer
never catches up at all (podster-kiw).")

(defun raft-link-stub (member link)
  "Lazily open and cache a channel+stub to this peer, or NIL if unreachable."
  (or (raft-peer-link-stub link)
      (handler-case
          (let ((channel (gr8s.security::make-raft-channel
                          (raft-member-credentials member)
                          (raft-peer-link-host link) (raft-peer-link-port link) 2
                          ;; Two seconds to connect. Each call then has its own
                          ;; deadline, the longest of them the snapshot completion:
                          ;; the socket must not give up before that does.
                          :read-timeout (+ *raft-artifact-completion-timeout* 5))))
            (setf (raft-peer-link-channel link) channel
                  (raft-peer-link-stub link) (gr8s.node.v1::make-raft-transport-stub channel)))
        ;; A stalled TLS handshake is a timeout, and it must not end this link's thread.
        ((or error sb-ext:timeout) () nil))))

(defparameter *raft-snapshot-failure-report-seconds* 30
  "Report a peer's failed snapshot transfers no more often than this.")

(defvar *raft-snapshot-send-progress* nil
  "While a link sends a snapshot, a list (SENT TOTAL) of octets that the sender
updates in place, so that a failure can say how far the transfer had got.")

(defun raft-snapshot-send-failure-report (peer condition seconds-since-last-report &optional progress)
  "Describe a snapshot transfer to PEER that ended in CONDITION, or NIL when one
was reported within the last *RAFT-SNAPSHOT-FAILURE-REPORT-SECONDS*. Raft sends
the snapshot again, so a transfer that fails the same way every time would
otherwise leave the joiner waiting for recovery with nothing in either journal.
PROGRESS is (SENT TOTAL) in octets: a failure after the last octet is the
receiver installing the snapshot, and one before it is the transfer itself."
  (when (or (null seconds-since-last-report)
            (>= seconds-since-last-report *raft-snapshot-failure-report-seconds*))
    (format nil "gr8s raft: snapshot transfer to ~A failed~@[ ~A~] and will be retried: ~A"
            peer
            (destructuring-bind (&optional sent total) progress
              (cond ((not (and sent total (plusp total))) nil)
                    ((>= sent total) (format nil "after sending all ~D bytes, waiting for it to be installed" total))
                    (t (format nil "at byte ~D of ~D" sent total))))
            condition)))

(defun raft-link-sender-loop (member link)
  "LINK's sender thread: while MEMBER runs, drain its outbox and Deliver each message
   to the peer, dropping the link (to be reopened) on any send error. A missing stub
   or failed delivery is simply dropped -- Raft retries recover it. A failed snapshot
   transfer is also reported: its retries can fail the same way for ever."
  (loop with last-failure-report = nil
        while (raft-member-running member) do
    (let ((batch (raft-link-wait-batch member link)))
      (unwind-protect
           (dolist (message batch)
             (let ((stub (raft-link-stub member link)))
               (when stub
                 (handler-case
                     (if (eq :install-snapshot (getf message :type))
                         (let ((*raft-snapshot-send-progress* (list 0 0)))
                          (handler-bind
                             ((error
                                (lambda (condition)
                                  (let ((report (raft-snapshot-send-failure-report
                                                 (raft-peer-link-id link) condition
                                                 (and last-failure-report
                                                      (/ (- (get-internal-real-time) last-failure-report)
                                                         internal-time-units-per-second))
                                                 *raft-snapshot-send-progress*)))
                                    (when report
                                      (setf last-failure-report (get-internal-real-time))
                                      (format t "~A~%" report)
                                      (finish-output))))))
                           (raft-link-send-snapshot member stub message :recipient-role (raft-peer-link-snapshot-role link))))
                         (raft-link-deliver-message
                          stub (if (raft-peer-link-sealed link)
                                   (raft-seal-message (raft-member-seal-key member) message)
                                   message)))
                   (error () (raft-link-drop link))))))
        (bt:with-lock-held ((raft-peer-link-lock link))
          (setf (raft-peer-link-active-items link) nil))))))

(define-condition raft-apply-error (error)
  ((underlying :initarg :underlying :reader raft-apply-error-underlying))
  (:documentation
   "Signalled when the application apply callback fails on a committed entry. The
Raft library leaves LAST-APPLIED un-advanced when apply signals, so the entry is
retried on a later apply pass. Containing this condition lets a background driver
retry instead of dying; any other error still propagates.")
  (:report (lambda (condition stream)
             (format stream "Raft apply callback failed (will retry): ~A"
                     (raft-apply-error-underlying condition)))))

(defparameter *raft-clock-late-report-seconds* 1/2
  "Report a pass of the clock thread that took this much longer than its tick.
Followers call an election after one to two seconds without a heartbeat.")

(defun raft-clock-lateness-report (tick-seconds slept lock-wait tick-time gc-time &optional holders)
  "Describe a clock pass that ran late, or NIL when it was on time. SLEPT is how
long the tick's sleep really took, LOCK-WAIT how long the member lock took to
get, TICK-TIME the tick itself, which applies committed entries; GC-TIME is the
collector's time over the whole pass. All in seconds. HOLDERS names the threads
seen holding the member lock while the clock waited for it."
  (let ((late (- (+ slept lock-wait tick-time) tick-seconds)))
    (when (>= late *raft-clock-late-report-seconds*)
      (format nil "gr8s raft: clock thread ~,1Fs late: its ~Dms sleep took ~,1Fs, ~
                   the member lock ~,1Fs to get~@[ (held by ~{~A~^, ~})~], ~
                   the tick ~,1Fs (~,1Fs of that pass in GC); ~
                   no heartbeat was sent meanwhile"
              late (round (* 1000 tick-seconds)) slept lock-wait holders tick-time gc-time))))

(defun grab-member-lock-noting-holders (member)
  "Take MEMBER's lock, which the caller must release, and return the names of the
threads seen holding it meanwhile: looked at every quarter second, so a holder
is named only when the wait was long enough to matter."
  (let ((lock (raft-member-lock member)) (holders nil))
    (loop until (sb-thread:grab-mutex lock :timeout 1/4)
          do (let ((owner (sb-thread:mutex-owner lock)))
               (when owner
                 (pushnew (or (sb-thread:thread-name owner) "an unnamed thread") holders
                          :test #'equal))))
    (nreverse holders)))

(defun raft-standing (node)
  "NODE's role, term and known leader: what an operator asks after a failover."
  (list (gr8s.raft::raft-node-role node)
        (gr8s.raft::raft-node-current-term node)
        (gr8s.raft:raft-node-leader-id node)))

(defun raft-standing-report (id before after)
  "Describe a change of standing from BEFORE to AFTER, or NIL when nothing changed."
  (unless (equal before after)
    (destructuring-bind (role term leader) after
      (format nil "gr8s raft: ~A is now ~(~A~) in term ~D, leader ~:[unknown~;~:*~A~]~
                   ~@[ (was ~{~(~A~) in term ~D, leader ~:[unknown~;~:*~A~]~})~]"
              id role term leader before))))

(defun raft-member-tick-loop (member tick-seconds)
  "MEMBER's clock thread: every TICK-SECONDS, drive RAFT-TICK under the member lock to
   advance the election and heartbeat timers, until the member stops. It reports
   when it runs late and when the member's role, term or leader changes: a clock
   that stops for longer than the election timeout costs the leader its place,
   and neither that nor the election was visible in any log (podster-0tg)."
  (let ((standing nil))
    (flet ((seconds-since (start)
             (/ (- (get-internal-real-time) start) internal-time-units-per-second)))
      (loop while (raft-member-running member) do
        (let ((pass-start (get-internal-real-time))
              (gc-start sb-ext:*gc-run-time*)
              (slept 0) (lock-wait 0) (tick-time 0) (holders nil) (now-standing standing))
          (sleep tick-seconds)
          (setf slept (seconds-since pass-start))
          (when (raft-member-running member)
            (let ((lock-start (get-internal-real-time)))
              (setf holders (grab-member-lock-noting-holders member))
              (unwind-protect
               (progn
                (setf lock-wait (seconds-since lock-start))
                (let ((tick-start (get-internal-real-time)))
                  ;; RAFT-TICK applies committed entries; a failing apply leaves
                  ;; LAST-APPLIED un-advanced for retry on the next tick and must never
                  ;; kill the clock thread (and with it the whole process). Only the
                  ;; typed apply failure is contained here; any other tick error still
                  ;; propagates.
                  (handler-case (raft-tick (raft-member-node member))
                    (raft-apply-error (condition)
                      (warn "~A" condition)))
                  (ignore-errors (raft-member-promote-learners member))
                  (raft-member-expire-snapshot-receiver member)
                  (setf tick-time (seconds-since tick-start)
                        now-standing (raft-standing (raft-member-node member)))))
               (sb-thread:release-mutex (raft-member-lock member))))
            (let ((late (raft-clock-lateness-report
                         tick-seconds slept lock-wait tick-time
                         (/ (- sb-ext:*gc-run-time* gc-start) internal-time-units-per-second)
                         holders))
                  (changed (raft-standing-report
                            (raft-node-id (raft-member-node member)) standing now-standing)))
              (when late (format *error-output* "~&~A~%" late))
              (when changed (format *error-output* "~&~A~%" changed))
              (setf standing now-standing))
            ;; Store startup checks may acquire outer application barriers. They must
            ;; run after releasing the member mutex, and never kill the tick clock.
            (let ((check (raft-member-startup-check-fn member)))
              (when check (ignore-errors (funcall check member))))))))))

(defun raft-member-configured-peer-p (member id)
  "Current configured remote member, including learners; not a retained old link."
  (let ((node (raft-member-node member)))
    (and (not (equal id (raft-node-id node)))
         (if (plusp (hash-table-count (raft-node-roles node)))
             (gethash id (raft-node-roles node))
             (member id (raft-node-peers node) :test #'equal)))))

(defun raft-member-note-receive-unlocked (member message)
  "Observe configured-peer, current-term protocol receipt after normal dispatch.
The production Deliver handler authenticates before calling dispatch. A normal
return can still reject a vote/log match; receipt is not quorum or apply health."
  (unless (sb-thread:holding-mutex-p (raft-member-lock member))
    (error "Raft receive observation requires the member lock"))
  (let* ((node (raft-member-node member)) (id (getf message :from))
         (term (getf message :term))
         (link (and (raft-member-configured-peer-p member id)
                    (gethash id (raft-member-links member)))))
    (when (and link (typep term '(integer 0 *))
               (= term (raft-node-current-term node))
               (member (getf message :type)
                       '(:request-vote :request-vote-reply :append-entries :append-entries-reply
                         :snapshot-chunk :install-snapshot-reply)))
      (bt:with-lock-held ((raft-peer-link-lock link))
        (incf (raft-peer-link-received-messages link))
        (setf (raft-peer-link-last-receive-ticks link) (get-internal-real-time)
              (raft-peer-link-last-receive-term link) term)))))

(defun raft-sender-checked-as-witness-p (node id)
  "True when what member ID sends is checked as a witness's is: a witness, or a learner,
which never leads, so entries it sends can only be its own (podster-cwf5)."
  (member (gethash id (raft-node-roles node)) '(:witness :learner)))

(defun raft-peer-link-snapshot-role (link)
  "The role a snapshot for LINK's member is cut for: a witness's, with no application
state, for any member not given the seal key, whatever role it joined as (podster-cwf5)."
  (if (raft-peer-link-sealed link) :witness (raft-peer-link-role link)))

(defun raft-member-dispatch-message-unlocked (member message)
  ;; A sealed entry is opened before it can reach this member's log, and one a
  ;; witness sends is checked; a refusal sends no reply, like any lost message.
  (setf message (raft-open-message
                 (raft-member-seal-key member) message
                 (raft-sender-checked-as-witness-p (raft-member-node member) (getf message :from))))
  (multiple-value-prog1
      (case (getf message :type)
        (:snapshot-chunk (raft-member-receive-snapshot-chunk member message))
        (:install-snapshot (error "Snapshots must use bounded chunk transport"))
        ;; RAFT-HANDLE-MESSAGE applies committed entries on this server thread; a
        ;; failing apply leaves LAST-APPLIED un-advanced for the tick loop to
        ;; retry and must not crash the thread (and with it the process). Send no
        ;; reply, so the leader re-sends and the entry is retried; any other error
        ;; still propagates.
        (t (handler-case (raft-handle-message (raft-member-node member) message)
             (raft-apply-error (condition) (warn "~A" condition) nil))))
    (raft-member-note-receive-unlocked member message)))

(defun raft-member-require-key-holder (member peer action)
  "Signal unless PEER, an authenticated member id, is a voter or is becoming one.
A witness votes and stores the log; it is given no way to write to the store or
to reach a node. PEER is NIL only when this member runs without credentials."
  (when (and peer
             (not (bt:with-lock-held ((raft-member-lock member))
                    (raft-peer-holds-seal-key-p (raft-member-node member) peer))))
    (gr8s.security::pki-fail "member-role-forbidden"
                             "Raft member ~A is not a voter and may not ~A" peer action)))

(defun raft-member-hears-sender-p (member id type)
  "True when this member takes a TYPE message from member ID. Caller holds the member lock.
A certificate from the cluster CA is not membership, and a member removed from the
configuration keeps its certificate until it expires: what it sends must not move
this member's term or log (podster-g4nm.38). The address book keeps every member
the configuration has ever named, so a member it names that the configuration no
longer does has left. Anyone else may belong to a configuration this member has
not applied yet -- the leader admitting a joiner, or one added while this member
was cut off -- and is heard, as Raft hears everyone: refusing it would leave this
member unable to catch up. The leader also hears the members it is adding, and
the acknowledgements of members it is removing until they learn they are out."
  (let ((node (raft-member-node member)))
    (cond ((raft-member-configured-peer-p member id) t)
          ((gethash id (raft-node-pending-members node)) t)
          ((gethash id (raft-node-departing-members node))
           (and (member type '(:append-entries-reply :install-snapshot-reply)) t))
          ((equal id (raft-node-id node)) nil)
          ;; A joiner waits as a learner whose configuration names only itself
          ;; until it is admitted; it has its seeds' addresses from the Join
          ;; response, not their roles. A founder alone is a voter.
          ((and (eq :learner (raft-node-self-role node))
                (null (raft-node-peers node))
                (loop for named being the hash-keys of (raft-node-roles node)
                      always (equal named (raft-node-id node))))
           t)
          (t (not (nth-value 1 (gethash id (raft-node-peer-addresses node))))))))

(defun raft-member-deliver (member message)
  "Dispatch MESSAGE, which the Deliver handler has authenticated, unless its sender has
left the configuration: RAFT-MEMBER-DISPATCH-MESSAGE checks, under the member lock it
takes anyway, so a message waits on the snapshot barriers as it always did."
  (raft-member-dispatch-message member message))

(defun raft-member-check-read-index-peer (member peer)
  "Signal unless MEMBER hears PEER, the member a ReadIndex request's certificate names:
a removed member's certificate must not make the leader confirm its leadership, as it
moves nothing else (podster-g4nm.44). PEER is NIL without credentials."
  (when peer
    (bt:with-lock-held ((raft-member-lock member))
      (raft-member-check-sender member (list :from peer :type :read-index)))))

(defun raft-member-check-sender (member message)
  "Signal, as for a sender posing as another member, so the sender sees why, unless
MEMBER hears MESSAGE's sender (RAFT-MEMBER-HEARS-SENDER-P). Caller holds the member lock."
  (let ((sender (getf message :from)))
    (unless (raft-member-hears-sender-p member sender (getf message :type))
      (gr8s.security::pki-fail "not-a-member" "Raft member ~A is not a member of this cluster" sender))))

(defun raft-member-dispatch-message (member message)
  "Acquire optional outer snapshot barriers BEFORE the member mutex.
Normal replication continues while the barrier drains outstanding application writers."
  (let ((barrier nil))
    (bt:with-lock-held ((raft-member-lock member))
      (raft-member-check-sender member message)
      (if (and (raft-member-snapshot-barrier-fn member)
               (or (raft-node-snapshot-pending (raft-member-node member))
                   (raft-member-snapshot-barrier-pending member)
                   (and (eq :snapshot-chunk (getf message :type)) (getf message :done)
                        (typep (getf message :last-index) '(integer 1 *))
                        (> (getf message :last-index) (raft-node-commit-index (raft-member-node member))))))
          (setf barrier (raft-member-snapshot-barrier-fn member))
          (return-from raft-member-dispatch-message (raft-member-dispatch-message-unlocked member message))))
    (let ((owner (bt:current-thread)) (started nil) (completed nil) (invalid nil))
      (funcall barrier member message
               (lambda ()
                 (unless (and (eq owner (bt:current-thread)) (not started))
                   (setf invalid t)
                   (error "Snapshot barrier must invoke dispatch synchronously exactly once"))
                 (setf started t)
                 (bt:with-lock-held ((raft-member-lock member))
                   (multiple-value-prog1 (raft-member-dispatch-message-unlocked member message)
                     (setf completed t)))))
      (unless (and completed (not invalid)) (error "Snapshot barrier did not complete dispatch")))))

;;; ---------------------------------------------------------------------------
;;; Lifecycle.

(defun start-raft-member (id &key (host "127.0.0.1") (port 0) apply-fn storage storage-path initial-role
                                  snapshot-fn restore-fn snapshot-directory prepare-fn validate-recovery-fn after-recovery-fn
                                  ;; election timeout ~1-2s at a 50ms tick; well above gRPC call latency
                                  (timeout-fn (lambda () (+ 20 (random 20))))
                                  (heartbeat-ticks 2)
                                  credentials
                                  (seal-key (raft-credentials-seal-key credentials)))
  "Create a member: a raft-node whose SEND-FN enqueues to per-peer outboxes, a
   RaftTransport gRPC server, and the delivery machinery. Peers are set with
   RAFT-MEMBER-SET-PEERS (so a fresh member cannot self-elect before it knows
   them); ticking starts with RAFT-MEMBER-START. STORAGE-PATH recovers a file WAL
   before opening the RPC listener and makes the member own/close that storage.
   PREPARE-FN installs callbacks on the new member before recovery; VALIDATE-RECOVERY-FN
   must approve its recovered WAL before node mutation. AFTER-RECOVERY-FN runs
   under the member mutex with the recovered owned WAL, before listening.
   INITIAL-ROLE keeps an unconfigured witness/learner from campaigning before join.
   SEAL-KEY defaults to the one a member holding the cluster CA key derives."
  (when (and storage storage-path) (error "Supply either storage or storage-path"))
  (dolist (callback (list prepare-fn validate-recovery-fn after-recovery-fn))
    (when (and callback (not (functionp callback))) (error "Invalid member startup callback")))
  (when (and after-recovery-fn (null storage-path))
    (error "After-recovery callback requires an owned WAL path"))
  (unless (member initial-role '(nil :voter :witness :learner)) (error "Invalid initial Raft role"))
  (let* ((member (make-raft-member :host host :port port :credentials credentials
                                  :seal-key seal-key
                                  :snapshot-directory snapshot-directory))
         (node (make-raft-node
                :id id :peers nil
                :heartbeat-timeout heartbeat-ticks :timeout-fn timeout-fn
                :apply-fn apply-fn :storage storage
                :snapshot-fn snapshot-fn :restore-fn restore-fn
                :send-fn (lambda (to msg)
                           (let ((link (gethash to (raft-member-links member))))
                             (when link (raft-link-enqueue link msg))))))
         (server (progn
                   (setf (raft-member-node member) node)
                   (when initial-role (setf (raft-node-self-role node) initial-role))
                   (when prepare-fn (funcall prepare-fn member))
                   (bt:with-lock-held ((raft-member-lock member))
                     (when storage-path
                       (recover-raft-node node storage-path
                         :validate-fn (when validate-recovery-fn
                                        (lambda (recovered) (funcall validate-recovery-fn member recovered))))
                       (setf (raft-member-owned-storage member) (gr8s.raft:raft-node-storage node))))
                   (handler-case
                       (progn
                         (when after-recovery-fn
                           (bt:with-lock-held ((raft-member-lock member))
                             (funcall after-recovery-fn member)))
                         (raft-member-reap-snapshot-orphans member)
                         (apply #'ag-grpc:make-grpc-server port :host host
                                (gr8s.security::raft-server-tls-options credentials)))
                     (error (condition)
                       (raft-member-close-owned-storage member)
                       (error condition))))))
    (setf (raft-member-node member) node
          (raft-member-grpc-server member) server
          (raft-member-running member) t)
    (gr8s.node.v1::register-raft-transport-service
     server
     :deliver-handler (lambda (request context)
                        (let ((msg (gr8s.security::authenticated-raft-message
                                    credentials request context)))
                          (raft-member-deliver member msg))
                        (make-instance 'gr8s.node.v1::raft-ack))
     :propose-handler
     (lambda (request context)
       (raft-member-require-key-holder
        member (and credentials (gr8s.security::authenticate-raft-peer credentials context))
        "propose a write")
       (let* ((wire (gr8s.node.v1::command request))
              (message (octets->raft-message wire))
              (command (getf message :command)))
         (multiple-value-bind (result committed index)
             ;; RAFT-MEMBER-PROPOSE-SYNC contains an inline single-voter apply
             ;; failure and returns :apply-failed, so this handler thread survives
             ;; and the forwarding follower re-sends while the tick loop retries.
             (raft-member-propose-sync member command :timeout 10)
           (make-instance 'gr8s.node.v1::raft-proposal-result
                          :committed (eq committed t)
                          :reason (if (eq committed t) "" (string-downcase (symbol-name committed)))
                          :index (or index 0)
                          :application-result
                          (if (and (consp command)
                                   (member (first command)
                                           '(:core-delta :pod-delta :node-delta :image-tracker)))
                              (raft-message->octets (list :result result))
                              (make-array 0 :element-type '(unsigned-byte 8)))))))
     :read-index-handler
     (lambda (request context)
       (declare (ignore request))
       (raft-member-check-read-index-peer
        member (and credentials (gr8s.security::authenticate-raft-peer credentials context)))
       (multiple-value-bind (index confirmed)
           (raft-member-confirm-leadership
            member (+ (get-internal-real-time) (* 2 internal-time-units-per-second)))
         (make-instance 'gr8s.node.v1::raft-read-index-result
                        :confirmed (eq confirmed t)
                        :reason (if (eq confirmed t) "" (string-downcase (symbol-name confirmed)))
                        :index (or index 0))))
     :join-handler (lambda (request context)
                     (let ((handler (raft-member-join-handler member)))
                       (if handler
                           (funcall handler request context)
                           (make-instance 'gr8s.node.v1::join-response :accepted nil))))
     :enroll-member-handler (lambda (request context)
                              (declare (ignore context))
                              (gr8s.security::raft-member-handle-enroll member request))
     :renew-member-handler (lambda (request context)
                             (gr8s.security::raft-member-handle-renew member request context))
     :relay-operation-handler
     (lambda (request context)
       (let* ((peer (and credentials
                         (gr8s.security::authenticate-raft-peer credentials context)))
              (source (slot-value request 'gr8s.node.v1::source-member))
              (variant (slot-value request 'gr8s.node.v1::payload-case))
              (payload (and variant
                            (slot-value request
                                        (find-symbol (symbol-name variant) :gr8s.node.v1))))
              (node-name (slot-value request 'gr8s.node.v1::node-name))
              (node-server (raft-member-operation-server member))
              (accepted nil)
              (failure ""))
         (when (and peer (not (equal peer source)))
           (gr8s.security::pki-fail "member-identity-mismatch"
                           "Raft member ~A relayed an operation as ~A" peer source))
         (raft-member-require-key-holder member peer "relay a node operation")
         (handler-case
             (setf accepted
                   (and node-server payload
                        (case variant
                          ((:operation-request :operation-input :operation-cancel)
                           (gr8s.apiserver::accept-routed-node-operation
                            node-server source node-name variant payload))
                          ((:operation-stream :operation-response)
                           (gr8s.apiserver::deliver-routed-node-operation
                            node-server variant payload))
                          (otherwise nil))))
           (error (condition) (setf failure (princ-to-string condition))))
         (make-instance 'gr8s.node.v1::routed-operation-result
                        :accepted (not (null accepted)) :error-message failure))))
    (setf (raft-member-server-thread member)
          (bt:make-thread (lambda () (ag-grpc:server-start server))
                          :name (format nil "gr8s raft server ~A" id)))
    (loop repeat 500
          until (and (eql :running (ag-grpc:server-state server)) (ag-grpc::server-socket server))
          do (sleep 0.01))
    (unless (ag-grpc::server-socket server)
      (stop-raft-member member)
      (error "raft member ~A gRPC server failed to start" id))
    ;; Connections accepted from it inherit TCP_NODELAY.
    (gr8s.security::set-tcp-nodelay (ag-grpc::server-socket server))
    (setf (raft-member-port member) (usocket:get-local-port (ag-grpc::server-socket server)))
    member))

(defun make-routed-operation (member variant node-name payload)
  "Build the peer RPC envelope for one node-operation frame."
  (let ((request
          (make-instance 'gr8s.node.v1::routed-operation
                         :source-member (raft-node-id (raft-member-node member))
                         :node-name node-name)))
    (setf (slot-value request 'gr8s.node.v1::payload-case) variant
          (slot-value request (find-symbol (symbol-name variant) :gr8s.node.v1)) payload)
    request))

(defun raft-link-relay-stub (member link)
  "LINK's operation-relay stub, connecting it first when it has none. Return the stub and
whether it was connected just now."
  (let ((stub (raft-peer-link-relay-stub link)))
    (if stub
        (values stub nil)
        (let ((channel (gr8s.security::make-raft-channel
                        (raft-member-credentials member)
                        (raft-peer-link-host link) (raft-peer-link-port link) 2)))
          (setf (raft-peer-link-relay-channel link) channel
                (raft-peer-link-relay-stub link) (gr8s.node.v1::make-raft-transport-stub channel))
          (values (raft-peer-link-relay-stub link) t)))))

(defun raft-link-relay-operation (member link variant node-name payload
                                  &key (relay #'gr8s.node.v1::raft-transport-relay-operation))
  "Send one operation frame to LINK. Return true when that peer accepted it, and as a
second value the reason it gave when it did not. A cached connection the peer has since
dropped, as a restart does, fails as it is written to: the frame never reached the new
process, so it goes again once on a new connection (podster-3ao). A timeout doesn't:
the frame may have arrived, and an operation must not start twice. A peer that can't be
reached -- refused, or too slow to finish TLS while it restarts -- didn't accept it, and
nothing is retried (podster-2aum)."
  (bt:with-lock-held ((raft-peer-link-relay-lock link))
    (loop
      ;; Connecting is inside the handler: its failure escaped once and ended the process.
      (let ((fresh (null (raft-peer-link-relay-stub link))))
        (handler-case
            (let* ((stub (raft-link-relay-stub member link))
                   (result (funcall relay stub (make-routed-operation member variant node-name payload)
                                    :timeout 3)))
              (return (values (slot-value result 'gr8s.node.v1::accepted)
                              (slot-value result 'gr8s.node.v1::error-message))))
          ((or error sb-ext:timeout) (condition)
            (raft-link-drop-relay link)
            ;; A deadline, or the peer's own answer, is an error too: only a
            ;; connection that failed under the frame sends it again.
            (unless (and (not fresh) (typep condition '(or stream-error usocket:socket-error)))
              (return (values nil (princ-to-string condition))))))))))

(defun raft-member-route-node-operation (member variant target-member node-name payload)
  "Route a node-operation frame through MEMBER's authenticated peer links.
With TARGET-MEMBER, send only there. Without it, offer a request to peers until
the member owning NODE-NAME's live agent session accepts it. Returns that peer's
id, or NIL and, from TARGET-MEMBER, the reason it gave."
  (if target-member
      (let ((link (gethash target-member (raft-member-links member))))
        (if link
            (multiple-value-bind (accepted reason)
                (raft-link-relay-operation member link variant node-name payload)
              (values (and accepted target-member) reason))
            (values nil "it is not a peer of this member")))
      (let ((links nil))
        (maphash (lambda (id link) (declare (ignore id)) (push link links))
                 (raft-member-links member))
        (dolist (link links)
          (when (raft-link-relay-operation member link variant node-name payload)
            (return (raft-peer-link-id link)))))))

(defun configure-raft-node-operation-routing (member node-server)
  "Connect NODE-SERVER's operation router to MEMBER's peer transport."
  (setf (raft-member-operation-server member) node-server
        (gr8s.apiserver::node-grpc-server-operation-router node-server)
        (lambda (variant target-member node-name payload)
          (raft-member-route-node-operation
           member variant target-member node-name payload)))
  node-server)

(defun raft-member-set-peers (member peers)
  "PEERS is a list of (id host port) for the OTHER members. Creates a per-peer
   delivery link + sender thread for each."
  (bt:with-lock-held ((raft-member-lock member))
    (setf (raft-node-peers (raft-member-node member)) (mapcar #'first peers)))
  (dolist (peer peers)
    (let ((link (make-raft-peer-link :id (first peer) :host (second peer) :port (third peer))))
      (setf (gethash (first peer) (raft-member-links member)) link
            (raft-peer-link-thread link)
            (bt:make-thread (lambda () (raft-link-sender-loop member link))
                            :name (format nil "gr8s raft link ~A->~A"
                                          (raft-node-id (raft-member-node member)) (first peer)))))))

(defun raft-member-start (member &key (tick-seconds 0.05))
  "Begin driving the election/heartbeat clock (call after peers are set)."
  (when (raft-member-credentials member)
    (setf (raft-member-renewal-thread member)
          (bt:make-thread (lambda () (gr8s.security::raft-renewal-loop member))
                          :name (format nil "gr8s raft renewal ~A" (raft-node-id (raft-member-node member))))))
  (when (and (raft-member-credentials member) (raft-member-seal-key member))
    ;; Voters must agree on this to open what a witness returns to them.
    (format t "gr8s raft: log entries are sealed for witnesses under key ~A~%"
            (raft-seal-key-id (raft-member-seal-key member)))
    (finish-output))
  (setf (raft-member-tick-thread member)
        (bt:make-thread (lambda () (raft-member-tick-loop member tick-seconds))
                        :name (format nil "gr8s raft tick ~A" (raft-node-id (raft-member-node member))))))

(defun raft-member-propose (member command &optional callback)
  "Propose COMMAND if this member is the leader; else (values nil nil)."
  (bt:with-lock-held ((raft-member-lock member))
    (raft-propose (raft-member-node member) command callback)))

(defun raft-member-wait-applied (member index deadline)
  "Wait until MEMBER has applied committed log INDEX, but no later than DEADLINE."
  (loop
    (when (bt:with-lock-held ((raft-member-lock member))
            (>= (raft-node-last-applied (raft-member-node member)) index))
      (return t))
    (when (>= (get-internal-real-time) deadline)
      (return nil))
    (sleep 0.005)))

(defun raft-member-forward-propose-sync (member command &key (timeout 10))
  "Forward COMMAND from follower MEMBER to its known leader and wait for commit.
   A remote commit does not complete until MEMBER has applied the returned log
   index, preserving read-after-write consistency for the serving API member.
   Returns (values application-result T) on commit, or (values NIL reason-keyword) when no
   leader is known or the leader refuses/times out.  The Raft transport's mutual
   TLS authenticates production members; plain transport remains available to
   tests."
  (let ((deadline (+ (get-internal-real-time)
                     (* timeout internal-time-units-per-second)))
        (last-reason :not-leader))
    (loop
      ;; Leadership can move while the store releases its lock and reaches this
      ;; hook. If it moved here, propose locally rather than forwarding to the
      ;; member that just stepped down.
      (when (raft-member-leader-p member)
        (multiple-value-bind (result committed index)
            (raft-member-propose-sync member command :timeout 2)
          (declare (ignore index))
          (when (eq committed t) (return (values result t)))
          (when (member committed '(:capacity :proposal-too-large))
            (return (values nil committed)))
          (setf last-reason committed)))
      (multiple-value-bind (leader address)
          (bt:with-lock-held ((raft-member-lock member))
            (let* ((node (raft-member-node member))
                   (leader (raft-node-leader-id node)))
              (values leader
                      (and leader (gethash leader (raft-node-peer-addresses node))))))
        (when (and leader address)
          (handler-case
              (let ((channel (gr8s.security::make-raft-channel
                              (raft-member-credentials member)
                              (first address) (second address) 2)))
                (unwind-protect
                     (let* ((stub (gr8s.node.v1::make-raft-transport-stub channel))
                            (request
                              (make-instance
                               'gr8s.node.v1::raft-proposal
                               :command (raft-message->octets (list :command command))))
                            (response
                              (gr8s.node.v1::raft-transport-propose
                               stub request :timeout 2)))
                       (if (gr8s.node.v1::committed response)
                           (let ((index (gr8s.node.v1::index response)))
                             (if (and (plusp index)
                                      (raft-member-wait-applied member index deadline))
                                 (let ((bytes (gr8s.node.v1::application-result response)))
                                   (return (values (when (plusp (length bytes))
                                                     (getf (octets->raft-message bytes) :result)) t)))
                                 (setf last-reason :timeout)))
                           (setf last-reason
                                 (or (find-symbol
                                      (string-upcase (gr8s.node.v1::reason response)) :keyword)
                                     :not-leader))))
                  (ignore-errors (ag-grpc:channel-close channel))))
            (error () (setf last-reason :timeout)))))
      (when (member last-reason '(:capacity :proposal-too-large))
        (return (values nil last-reason)))
      (when (>= (get-internal-real-time) deadline)
        (return (values nil last-reason)))
      ;; Elections and the membership transition are expected transient states;
      ;; retry inside the caller's commit budget instead of leaking not-leader.
      (sleep 0.05))))

(defun raft-member-leader-p (member)
  "Whether MEMBER is currently the Raft leader (read under the member lock)."
  (bt:with-lock-held ((raft-member-lock member)) (raft-leader-p (raft-member-node member))))

(defun raft-stop-remaining-seconds (deadline)
  "Seconds left until DEADLINE (internal time), floored so a join or lock grab
   past the deadline still gets one short chance instead of none."
  (max 0.1 (/ (- deadline (get-internal-real-time))
              internal-time-units-per-second)))

(defun raft-stop-join-or-abandon (thread deadline what)
  "Join THREAD within DEADLINE (internal time); a thread that will not exit is
   abandoned with a warning so shutdown always completes -- the exiting process
   reclaims it (podster-2pm). An already-finished or aborted thread counts as
   joined."
  (when (and thread (bt:thread-alive-p thread))
    (let ((seconds (raft-stop-remaining-seconds deadline)))
      (handler-case (sb-thread:join-thread thread :timeout seconds)
        (sb-thread:join-thread-error ()
          (when (bt:thread-alive-p thread)
            (warn "gr8s raft shutdown: ~A thread did not exit within ~,1F seconds; abandoning it"
                  what seconds)))))))

(defun stop-raft-member (member &key (timeout 10))
  "Stop MEMBER: clear its running flag and join its tick, renewal and per-peer sender
   threads, drop every link, and stop its gRPC server. Errors from any one teardown
   are ignored, and no join outlives TIMEOUT seconds in total -- a worker thread that
   will not exit is abandoned with a warning -- so shutdown always completes
   (podster-2pm: an unreachable peer mid-config-change once hung this join until
   systemd killed the process)."
  (let ((deadline (+ (get-internal-real-time)
                     (round (* timeout internal-time-units-per-second)))))
    (setf (raft-member-running member) nil)
    (maphash (lambda (id link)
               (declare (ignore id))
               (bt:with-lock-held ((raft-peer-link-lock link))
                 (bt:condition-notify (raft-peer-link-changed link))))
             (raft-member-links member))
    (raft-stop-join-or-abandon (raft-member-tick-thread member) deadline "tick")
    (raft-stop-join-or-abandon (raft-member-renewal-thread member) deadline "certificate renewal")
    (maphash (lambda (id link)
               (raft-stop-join-or-abandon (raft-peer-link-thread link) deadline
                                          (format nil "peer ~A sender" id))
               (raft-link-drop link)
               (raft-link-drop-relay link))
             (raft-member-links member))
    (raft-read-gate-drop-leader (raft-member-read-gate member))
    (ignore-errors (ag-grpc:server-stop (raft-member-grpc-server member)))
    (raft-stop-join-or-abandon (raft-member-server-thread member) deadline "gRPC server")
    ;; An abandoned worker may still hold the member lock; a bounded grab keeps
    ;; even the final storage teardown from blocking shutdown.
    (let ((seconds (raft-stop-remaining-seconds deadline)))
      (if (sb-thread:grab-mutex (raft-member-lock member) :timeout seconds)
          (unwind-protect
               (unwind-protect
                    (unwind-protect (raft-member-clear-snapshot-receiver member)
                      (raft-member-close-snapshot-root member))
                 (raft-member-close-owned-storage member))
            (sb-thread:release-mutex (raft-member-lock member)))
          (warn "gr8s raft shutdown: member lock still held after ~,1F seconds; leaving storage for process exit"
                seconds)))))
