;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Deleting a Node an agent registered (work item C3).

(in-package #:gr8s/tests)

(in-suite gr8s)

(defun live-node-session-p (server node-name)
  (let ((session (bt:with-lock-held ((gr8s.apiserver::node-grpc-server-lock server))
                   (gethash node-name (gr8s.apiserver::node-grpc-server-sessions server)))))
    (and session (not (gr8s.apiserver::node-agent-session-evicted-p session)))))

(test deleting-an-agents-node-revokes-it-closes-its-session-and-frees-its-cidr
  (with-temporary-store (store path)
    (let* ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "pki/" path)))
           (server (gr8s.apiserver::start-node-grpc-server
                    store :host "127.0.0.1" :port 0 :pki pki
                    :cluster-pod-cidr "10.96.0.0/12" :node-prefix 20))
           (port (gr8s.apiserver::node-grpc-server-port server))
           (directory (merge-pathnames "worker-b/" path))
           (private-key (merge-pathnames "node.key" directory))
           (certificate (merge-pathnames "node.crt" directory))
           (ca-certificate (merge-pathnames "ca.crt" directory))
           (identity (merge-pathnames "identity.json" directory))
           (stop nil)
           (agent nil))
      (unwind-protect
           (progn
             (gr8s.agent::enroll-node-over-grpc
              "127.0.0.1" port "worker-b" (gr8s.security::create-join-token pki "worker-b")
              (gr8s.security::cluster-pki-ca-fingerprint pki) private-key certificate ca-certificate)
             (is (string= "10.96.0.0/20" (gr8s.model::node-record-pod-cidr
                                          (gr8s.controllers::get-node store "worker-b"))))
             (gr8s.apiserver::publish-node-desired-state server "worker-b" (empty-desired-snapshot))
             (setf agent (bt:make-thread
                          (lambda ()
                            (ignore-errors
                             (gr8s.agent::run-node-session
                              "127.0.0.1" port "worker-b" identity
                              (lambda (snapshot) (declare (ignore snapshot)))
                              :ca-certificate-path ca-certificate
                              :certificate-path certificate :private-key-path private-key
                              :reconnect-delay 0.05 :stop-predicate (lambda () stop))))
                          :name "test agent worker-b"))
             (is (poll-until (lambda () (live-node-session-p server "worker-b")) :timeout 20)
                 "the agent holds a session")
             ;; The agent's Node is deleted through the API.
             (let* ((http (start-server :address "127.0.0.1" :port 0 :store store
                                        :runtime (make-fake-runtime)))
                    (*core-api-port* (hunchentoot:acceptor-port http)))
               (unwind-protect (check-core-status 200 "/api/v1/nodes/worker-b" :method :delete)
                 (stop-server http)))
             (is (null (gethash "worker-b" (gr8s.store::pod-store-nodes store))))
             (is (integerp (gr8s.resources::node-certificate-revoked-through store "worker-b"))
                 "its certificates are revoked")
             (is (poll-until (lambda () (not (live-node-session-p server "worker-b"))) :timeout 10)
                 "its session is closed")
             ;; The agent keeps trying; it neither gets a session nor brings the Node back.
             (sleep 1)
             (is (not (live-node-session-p server "worker-b")))
             (is (null (gethash "worker-b" (gr8s.store::pod-store-nodes store))))
             (signals error
               (gr8s.agent::run-node-session
                "127.0.0.1" port "worker-b" identity
                (lambda (snapshot) (declare (ignore snapshot)))
                :ca-certificate-path ca-certificate
                :certificate-path certificate :private-key-path private-key
                :max-sessions 1 :reconnect-delay 0.01))
             ;; Its Pod CIDR goes to the next node to enroll.
             (let ((next (merge-pathnames "worker-c/" path)))
               (gr8s.agent::enroll-node-over-grpc
                "127.0.0.1" port "worker-c" (gr8s.security::create-join-token pki "worker-c")
                (gr8s.security::cluster-pki-ca-fingerprint pki)
                (merge-pathnames "node.key" next) (merge-pathnames "node.crt" next)
                (merge-pathnames "ca.crt" next)))
             (is (string= "10.96.0.0/20" (gr8s.model::node-record-pod-cidr
                                          (gr8s.controllers::get-node store "worker-c"))))
             ;; Re-enrolling under the deleted name with a new token works.
             (let ((again (merge-pathnames "worker-b-again/" path)))
               (gr8s.agent::enroll-node-over-grpc
                "127.0.0.1" port "worker-b" (gr8s.security::create-join-token pki "worker-b")
                (gr8s.security::cluster-pki-ca-fingerprint pki)
                (merge-pathnames "node.key" again) (merge-pathnames "node.crt" again)
                (merge-pathnames "ca.crt" again))
               (is (gr8s.security::verify-node-certificate
                    pki (uiop:read-file-string (merge-pathnames "node.crt" again)) "worker-b"
                    :revoked-through (gr8s.resources::node-certificate-revoked-through store "worker-b"))
                   "the new certificate is accepted despite the revocation")))
        (setf stop t)
        (when agent (ignore-errors (bt:join-thread agent)))
        (gr8s.apiserver::stop-node-grpc-server server)))))

(defun snapshot-route-node-names (server node-name)
  (sort (mapcar (lambda (route) (slot-value route 'gr8s.node.v1::node-name))
                (slot-value (gr8s.apiserver::current-node-snapshot server node-name)
                            'gr8s.node.v1::routes))
        #'string<))

(test a-deleted-node-leaves-other-nodes-topology-and-the-image-tracker
  (with-temporary-store (store path)
    (assert path)
    (flet ((node (name cidr address)
             (gr8s.controllers::register-node
              store (gr8s.model::make-node-record :id name :name name :pod-cidr cidr
                                                  :underlay-address address))))
      (node "host" "10.88.0.0/24" "192.0.2.10")
      (node "other" "10.88.1.0/24" "192.0.2.11")
      (node "gone" "10.88.2.0/24" "192.0.2.12"))
    (let* ((server (gr8s.apiserver::%make-node-grpc-server :store store :overlay-backend "vxlan"))
           (tracker (gr8s.apiserver::node-grpc-server-image-tracker server))
           (digest (concatenate 'string "sha256:" (make-string 64 :initial-element #\a))))
      (gr8s.apiserver::publish-node-desired-state
       server "host" (gr8s.apiserver::attach-node-topology
                      server "host" (gr8s.apiserver::node-desired-state-snapshot store "host")))
      (is (equal '("gone" "other") (snapshot-route-node-names server "host")))
      (gr8s.image-distribution::tracker-acquire-origin tracker digest "gone")
      (is (gr8s.image-distribution::live-origin-lease tracker digest (get-universal-time)))
      (let ((known (gr8s.apiserver::forget-deleted-nodes server nil)))
        (is (equal '("gone" "host" "other") (sort (copy-list known) #'string<)))
        (is (equal known (gr8s.apiserver::forget-deleted-nodes server known))
            "nothing deleted, nothing forgotten")
        (gr8s.store::with-store-lock (store)
          (gr8s.apiserver::remove-node-unlocked
           store (gethash "gone" (gr8s.store::pod-store-nodes store))))
        (is (equal '("host" "other")
                   (sort (copy-list (gr8s.apiserver::forget-deleted-nodes server known)) #'string<))))
      (is (equal '("other") (snapshot-route-node-names server "host"))
          "the deleted node's route and peer are gone from the others' published topology")
      (is (null (gr8s.image-distribution::live-origin-lease tracker digest (get-universal-time)))
          "it holds no origin lease"))))
