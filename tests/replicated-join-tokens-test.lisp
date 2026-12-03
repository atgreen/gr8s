;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Worker join tokens every HA member accepts, once (work item C2b).

(in-package #:gr8s/tests)

(in-suite gr8s)

(defmacro with-ha-member-pair ((leader follower) &body body)
  "Run BODY with LEADER and FOLLOWER bound to the stores of a founded two-voter cluster."
  (let ((p1 (gensym "P1")) (p2 (gensym "P2")) (h1 (gensym "H1")) (h2 (gensym "H2")))
    `(with-temporary-store (,leader ,p1)
       (with-temporary-store (,follower ,p2)
         (declare (ignore ,p1 ,p2))
         (let ((,h1 nil) (,h2 nil))
           (unwind-protect
                (progn
                  (setf ,h1 (gr8s.ha::start-ha-control-plane ,leader :id "cp1" :init t))
                  (assert (poll-until (lambda () (gr8s.ha::ha-control-plane-leader-p ,h1))))
                  (setf ,h2 (gr8s.ha::start-ha-control-plane
                             ,follower :id "cp2" :join-host "127.0.0.1"
                                       :join-port (gr8s.raft.transport::raft-member-port
                                                   (gr8s.ha::ha-control-plane-member ,h1))))
                  (assert (poll-until
                           (lambda () (member "cp2" (cl-raft::raft-node-peers
                                                     (gr8s.raft.transport::raft-member-node
                                                      (gr8s.ha::ha-control-plane-member ,h1)))
                                              :test #'equal))))
                  ,@body)
             (when ,h2 (gr8s.ha::stop-ha-control-plane ,h2))
             (when ,h1 (gr8s.ha::stop-ha-control-plane ,h1))))))))

(defun replicated-token-state (store token)
  (let ((record (gr8s.resources::replicated-join-token
                 store (gr8s.security::join-token-identifier token))))
    (and record (gethash "state" record))))

(defun spend-reason (store token node-name)
  (pki-error-reason-from
   (lambda () (gr8s.resources::spend-replicated-join-token store token node-name))))

(test ha-members-accept-a-join-token-made-on-another-member-once
  (with-temporary-pki (pki pki-path)
    (assert pki-path)
    (with-ha-member-pair (s1 s2)
      (let ((token (gr8s.security::create-join-token pki "worker-a" :ttl 3600))
            (expired (gr8s.security::create-join-token pki "worker-b" :ttl 3600))
            (revoked (gr8s.security::create-join-token pki "worker-c" :ttl 3600)))
        (set-test-token-expiry pki expired (get-universal-time))
        ;; The member the CLI ran on publishes its tokens.
        (is (= 2 (gr8s.resources::publish-local-join-tokens s1 pki))
            "the two live worker tokens are published, the expired one isn't")
        (is (= 0 (gr8s.resources::publish-local-join-tokens s1 pki)) "publishing is idempotent")
        (is (null (replicated-token-state s1 expired)))
        (is (string= "token-published"
                     (pki-error-reason-from
                      (lambda () (gr8s.security::validate-token pki token "worker-a"))))
            "a published token's file can no longer be spent locally")
        (is (poll-until (lambda () (equal "unused" (replicated-token-state s2 token))) :timeout 10)
            "the token reaches the other member")
        ;; Spent through the other member: once, and the wrong node can't.
        (is (string= "node-name-mismatch" (spend-reason s2 token "worker-z")))
        (is-true (gr8s.resources::spend-replicated-join-token s2 token "worker-a"))
        (is (poll-until (lambda () (equal "used" (replicated-token-state s1 token))) :timeout 10))
        (is (string= "token-already-used" (spend-reason s1 token "worker-a")))
        (is (string= "token-already-used" (spend-reason s2 token "worker-a")))
        ;; Revoked on one member, refused on the other.
        (is-true (gr8s.resources::revoke-replicated-join-token
                  s1 (gr8s.security::join-token-identifier revoked)))
        (is (poll-until (lambda () (equal "revoked" (replicated-token-state s2 revoked))) :timeout 10))
        (is (string= "token-revoked" (spend-reason s2 revoked "worker-c")))
        (is (string= "invalid-token" (spend-reason s2 expired "worker-b"))
            "an expired token was never published, so no member knows it")))))

(test ha-members-spending-one-join-token-at-once-get-it-once
  (with-temporary-pki (pki pki-path)
    (assert pki-path)
    (with-ha-member-pair (s1 s2)
      (let ((token (gr8s.security::create-join-token pki "worker-a" :ttl 3600)))
        (gr8s.resources::publish-local-join-tokens s1 pki)
        (is (poll-until (lambda () (equal "unused" (replicated-token-state s2 token))) :timeout 10))
        (let* ((results (make-array 2 :initial-element :pending))
               (threads (loop for store in (list s1 s2)
                              for index from 0
                              collect (let ((store store) (index index))
                                        (bt:make-thread
                                         (lambda ()
                                           (setf (aref results index)
                                                 (or (spend-reason store token "worker-a") :spent))))))))
          (mapc #'bt:join-thread threads)
          (is (= 1 (count :spent results)) "exactly one member spends it: ~S" results)
          (is (= 1 (count "token-already-used" results :test #'equal)) "~S" results))))))

(test ha-enrollment-checks-the-csr-before-spending-the-token
  (with-temporary-pki (pki pki-path)
    (with-ha-member-pair (s1 s2)
      (assert s2)
      (let* ((token (gr8s.security::create-join-token pki "worker-a" :ttl 3600))
             (fingerprint (gr8s.security::cluster-pki-ca-fingerprint pki))
             (other-csr (gr8s.security::generate-node-key-and-csr
                         "worker-b" (merge-pathnames "worker-b.key" pki-path)))
             (csr (gr8s.security::generate-node-key-and-csr
                   "worker-a" (merge-pathnames "worker-a.key" pki-path))))
        (is (string= "csr-name-mismatch"
                     (pki-error-reason-from
                      (lambda () (gr8s.resources::enroll-node-with-replicated-token
                                  s1 pki "worker-a" token fingerprint other-csr)))))
        (is (member (replicated-token-state s1 token) '(nil "unused") :test #'equal)
            "a refused CSR doesn't spend the token")
        (let ((certificate (gr8s.resources::enroll-node-with-replicated-token
                            s1 pki "worker-a" token fingerprint csr)))
          (is-true (gr8s.security::verify-node-certificate pki certificate "worker-a")))
        (is (equal "used" (replicated-token-state s1 token)))))))

(test join-token-records-are-stale-a-day-after-they-stop-working
  (let ((day (* 24 60 60)) (now 1000000))
    (flet ((record (&rest pairs)
             (let ((table (make-hash-table :test #'equal)))
               (loop for (key value) on pairs by #'cddr do (setf (gethash key table) value))
               table))
           (stale-p (record) (gr8s.security::join-token-record-stale-p record now)))
      (is (not (stale-p (record "state" "unused"))) "an unused token with no expiry stays")
      (is (not (stale-p (record "state" "unused" "expiresAt" (- now 10)))) "just expired: kept a day")
      (is (stale-p (record "state" "unused" "expiresAt" (- now day 1))))
      (is (not (stale-p (record "state" "used" "changedAt" (- now 10)))))
      (is (stale-p (record "state" "used" "changedAt" (- now day 1))))
      (is (stale-p (record "state" "revoked" "changedAt" (- now day 1))))
      (is (not (stale-p (record "state" "published" "changedAt" (- now 10)))))
      (is (stale-p (record "state" "used")) "a used record from before changedAt goes"))))

(test stale-local-join-token-files-are-deleted
  (with-temporary-pki (pki path)
    (assert path)
    (let* ((later (+ (get-universal-time) (* 2 24 60 60)))
           (live (gr8s.security::create-join-token pki "worker-a"))
           (short (gr8s.security::create-join-token pki "worker-b" :ttl 60))
           (spent (gr8s.security::create-join-token pki "worker-c")))
      (enroll-with-token pki path "worker-c" spent)
      (is (= 0 (gr8s.security::prune-local-join-tokens pki)) "nothing is a day stale yet")
      (is (= 2 (gr8s.security::prune-local-join-tokens pki :now later)))
      (is (gr8s.security::load-token-record pki (gr8s.security::join-token-identifier live))
          "an unused token with no expiry is kept")
      (dolist (gone (list short spent))
        (is (string= "invalid-token"
                     (pki-error-reason-from
                      (lambda () (gr8s.security::load-token-record
                                  pki (gr8s.security::join-token-identifier gone))))))))))

(test stale-replicated-join-tokens-are-pruned-on-every-member
  (with-temporary-pki (pki pki-path)
    (assert pki-path)
    (with-ha-member-pair (s1 s2)
      (let ((later (+ (get-universal-time) (* 2 24 60 60)))
            (live (gr8s.security::create-join-token pki "worker-a"))
            (spent (gr8s.security::create-join-token pki "worker-b" :ttl 3600)))
        (gr8s.resources::publish-local-join-tokens s1 pki)
        (gr8s.resources::spend-replicated-join-token s1 spent "worker-b")
        (is (null (gr8s.resources::prune-replicated-join-tokens s2)) "nothing stale, nothing written")
        (is (poll-until (lambda () (equal "used" (replicated-token-state s2 spent))) :timeout 10))
        (is (= 1 (gr8s.resources::prune-replicated-join-tokens s2 :now later)))
        (is (poll-until (lambda () (null (replicated-token-state s1 spent))) :timeout 10)
            "the pruned record is gone on the other member too")
        (is (equal "unused" (replicated-token-state s1 live)))))))

(test replicated-join-tokens-are-extended-on-every-member
  (with-temporary-pki (pki pki-path)
    (assert pki-path)
    (with-ha-member-pair (s1 s2)
      (let* ((token (gr8s.security::create-join-token pki "worker-a" :ttl 600))
             (identifier (gr8s.security::join-token-identifier token))
             (later (+ (get-universal-time) 7200)))
        (gr8s.resources::publish-local-join-tokens s1 pki)
        (is (poll-until (lambda () (gr8s.resources::replicated-join-token s2 identifier)) :timeout 10))
        (is-true (gr8s.resources::extend-replicated-join-token s2 identifier later))
        (is (null (gr8s.resources::extend-replicated-join-token s2 identifier (- later 100)))
            "an extension never shortens it")
        (is (poll-until (lambda () (eql later (gethash "expiresAt" (gr8s.resources::replicated-join-token
                                                                     s1 identifier))))
                        :timeout 10))
        (gr8s.resources::spend-replicated-join-token s1 token "worker-a")
        (is (null (gr8s.resources::extend-replicated-join-token s1 identifier (+ later 100)))
            "a spent token isn't extended")))))
