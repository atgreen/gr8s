;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Adding a node by pasting the command a NodeJoin answers with (podster-97em).

(in-package #:gr8s/tests)

(in-suite gr8s)

(defparameter +test-executable-sha256+ (make-string 64 :initial-element #\e))

(defun test-node-join-command (pki &key (node-name "worker-3") (token (gr8s.security::create-join-token pki node-name))
                                        (servers '("10.0.0.10:7443")))
  (gr8s.server::node-join-command :node-name node-name :token token
                                  :ca-pin (gr8s.security::cluster-pki-ca-fingerprint pki)
                                  :servers servers :version "v1.37.2-gr8s.30" :architecture "amd64"
                                  :executable-sha256 +test-executable-sha256+))

(defun node-join-script (command)
  "The script inside COMMAND's sh -c '...'."
  (is (uiop:string-prefix-p "sh -c '" command))
  (subseq command (length "sh -c '") (position #\' command :from-end t)))

(defun node-join-install-arguments (script)
  "The words of INSTALL_GR8S_EXEC_ARGS in SCRIPT."
  (let* ((start (+ (search "INSTALL_GR8S_EXEC_ARGS=\"" script) (length "INSTALL_GR8S_EXEC_ARGS=\"")))
         (end (position #\" script :start start)))
    (uiop:split-string (subseq script start end) :separator '(#\Space))))

(defun node-join-token (script)
  "The token SCRIPT writes to its join-token file."
  (let* ((start (+ (search "printf %s " script) (length "printf %s ")))
         (end (position #\Space script :start start)))
    (subseq script start end)))

(test a-join-command-checks-everything-it-downloads-before-running-it
  (with-temporary-pki (pki path)
    (let* ((token (gr8s.security::create-join-token pki "worker-3" :ttl 600))
           (command (test-node-join-command pki :token token :servers '("10.0.0.10:7443" "10.0.0.11:7443")))
           (script (node-join-script command))
           (words (node-join-install-arguments script)))
      (is (= 2 (count #\' command)) "the only quotes are sh -c's own, so it pastes as one command")
      (is (= 1 (count-matches token command)) "the token appears once")
      (is (equal token (node-join-token script)) "written to a file, never on a command line")
      (is (search "INSTALL_GR8S_TOKEN_FILE=\"$work/join-token\"" script))
      (is (search "umask 077" script) "so the token's file is private")
      (is (search "https://github.com/atgreen/gr8s/releases/download/v1.37.2-gr8s.30/gr8s-linux-amd64" script))
      (is (search "https://raw.githubusercontent.com/atgreen/gr8s/v1.37.2-gr8s.30/\"$script\"" script))
      (is (search (format nil "~A  gr8s" +test-executable-sha256+) script))
      (dolist (entry gr8s.server::+node-join-scripts+)
        (is (search (format nil "~A  ~A" (second entry) (first entry)) script) "~A is checked" (first entry)))
      (is (< (search "sha256sum -c" script) (search "chmod 755 gr8s" script) (search "sh install.sh" script))
          "nothing runs before every download is checked")
      (is (search "x86_64|amd64) ;;" script) "another architecture is refused")
      (is (equal "agent" (first words)))
      (is (equal "10.0.0.10:7443,10.0.0.11:7443" (argument-after words "--server")))
      (is (equal "worker-3" (argument-after words "--node-name")))
      (is (equal (gr8s.security::cluster-pki-ca-fingerprint pki) (argument-after words "--ca-pin")))
      (let ((file (merge-pathnames "join-command.sh" path)))
        (with-open-file (out file :direction :output :if-exists :supersede)
          (write-string script out))
        (is (zerop (nth-value 2 (uiop:run-program (list "sh" "-n" (namestring file)) :ignore-error-status t)))
            "the script is valid sh")))))

(test a-join-command-pins-the-scripts-this-build-was-made-from
  (dolist (entry gr8s.server::+node-join-scripts+)
    (is (equal (ironclad:byte-array-to-hex-string
                (ironclad:digest-file :sha256 (asdf:system-relative-pathname :gr8s (first entry))))
               (second entry))
        "~A's digest is the file's" (first entry))))

(test a-join-command-holds-only-checked-words
  (with-temporary-pki (pki path)
    (assert path)
    (flet ((refused-p (&rest arguments)
             (handler-case (progn (apply #'test-node-join-command pki arguments) nil)
               (error () t))))
      (is-true (refused-p :node-name "Worker_3" :token (gr8s.security::create-join-token pki "worker-4")))
      (is-true (refused-p :servers '("10.0.0.10:7443';reboot;'")))
      (is-true (refused-p :token "not-a-token")))))

(test a-node-enrolls-with-what-its-join-command-holds
  (with-temporary-store (store path)
    (let* ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "pki/" path)))
           (server (gr8s.apiserver::start-node-grpc-server
                    store :host "127.0.0.1" :port 0 :pki pki
                    :cluster-pod-cidr "10.96.0.0/12" :node-prefix 20))
           (port (gr8s.apiserver::node-grpc-server-port server))
           (directory (merge-pathnames "worker-3/" path)))
      (unwind-protect
           (let* ((join (funcall (gr8s.server::make-node-join-fn
                                  store pki (lambda () (list (format nil "127.0.0.1:~D" port)))
                                  :version "v1.37.2-gr8s.30")
                                 "worker-3" 600))
                  (script (node-join-script (gethash "command" join)))
                  (words (node-join-install-arguments script))
                  (server-address (argument-after words "--server"))
                  (colon (position #\: server-address)))
             (is (equal "v1.37.2-gr8s.30" (gethash "version" join)))
             (is (stringp (gethash "expiresAt" join)))
             (gr8s.agent::enroll-node-over-grpc
              (subseq server-address 0 colon) (parse-integer server-address :start (1+ colon))
              (argument-after words "--node-name") (node-join-token script) (argument-after words "--ca-pin")
              (merge-pathnames "node.key" directory) (merge-pathnames "node.crt" directory)
              (merge-pathnames "ca.crt" directory))
             (is (gr8s.controllers::get-node store "worker-3")))
        (gr8s.apiserver::stop-node-grpc-server server)))))

(defun post-node-join (name &key (status 201) spec)
  (check-core-status status "/apis/gr8s.io/v1/nodejoins" :method :post
    :object (gr8s.resources::core-object
             "apiVersion" "gr8s.io/v1" "kind" "NodeJoin"
             "metadata" (gr8s.resources::core-object "name" name)
             "spec" (or spec (gr8s.resources::core-object)))))

(defmacro with-node-join-api ((store pki &key (version "v1.37.2-gr8s.30") (servers ''("10.0.0.10:7443"))) &body body)
  `(with-temporary-store (,store path)
     (let* ((,pki (gr8s.security::ensure-cluster-pki (merge-pathnames "pki/" path)))
            (server (start-server :address "127.0.0.1" :port 0 :store ,store :runtime (make-fake-runtime)
                                  :node-join-fn (gr8s.server::make-node-join-fn
                                                 ,store ,pki (lambda () ,servers) :version ,version)))
            (*core-api-port* (hunchentoot:acceptor-port server)))
       (unwind-protect (progn ,@body) (stop-server server)))))

(test the-api-answers-a-node-join-with-its-command
  (with-node-join-api (store pki)
    (let ((discovery (check-core-status 200 "/apis/gr8s.io/v1")))
      (is (equalp #("create") (gethash "verbs" (find "nodejoins" (gethash "resources" discovery)
                                                     :key (lambda (r) (gethash "name" r)) :test #'equal)))))
    (let* ((join (post-node-join "worker-3" :spec (gr8s.resources::core-object "ttlSeconds" 900)))
           (status (gethash "status" join)))
      (is (equal "NodeJoin" (gethash "kind" join)))
      (is (equal 900 (gethash "ttlSeconds" (gethash "spec" join))))
      (is (search "--node-name worker-3" (gethash "command" status)))
      (is (equalp #("10.0.0.10:7443") (gethash "servers" status)))
      (let ((token (node-join-token (node-join-script (gethash "command" status)))))
        (is (gr8s.security::validate-token pki token "worker-3" :expected-role :node)
            "the command's token joins worker-3")
        (is (<= 890 (- (gethash "expiresAt" (gr8s.security::load-token-record
                                              pki (gr8s.security::join-token-identifier token)))
                       (get-universal-time))
                900)
            "for the lifetime asked")))
    (is (equal 3600 (gethash "ttlSeconds" (gethash "spec" (post-node-join "worker-4"))))
        "an hour unless it says")))

(test the-api-refuses-a-node-join-it-cant-honour
  (with-node-join-api (store pki)
    (values pki)
    (post-node-join "Worker_3" :status 422)
    (post-node-join "worker-3" :status 422 :spec (gr8s.resources::core-object "ttlSeconds" 5))
    (post-node-join "worker-3" :status 422 :spec (gr8s.resources::core-object "ttlSeconds" (* 2 86400)))
    (check-core-status 405 "/apis/gr8s.io/v1/nodejoins")
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "worker-1-id" :name "worker-1" :pod-cidr "10.88.9.0/24"))
    (post-node-join "worker-1" :status 409))
  (with-node-join-api (store pki :version "v1.37.2-g1a2b3c4")
    (values store pki)
    (is (search "development build" (gethash "message" (post-node-join "worker-3" :status 409)))))
  (with-node-join-api (store pki :servers nil)
    (values store pki)
    (is (search "--node-address" (gethash "message" (post-node-join "worker-3" :status 409))))))

(test the-dashboard-nodes-tab-adds-a-node-through-the-api
  (with-node-join-api (store pki)
    (values pki)
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "worker-1-id" :name "worker-1"
                                                                        :pod-cidr "10.88.9.0/24"))
    (let ((acceptor (make-instance 'gr8s.server::gr8s-dashboard-acceptor
                                   :address "127.0.0.1" :port 0 :shell-path "/ui/tok/"
                                   :tabs '(("nodes" "/nodes/tok/" "Nodes"))
                                   :nodes (list :server (format nil "http://127.0.0.1:~D" *core-api-port*))
                                   :nodes-base "/nodes/tok/"
                                   :proxy-fn (lambda (&rest arguments) (declare (ignore arguments)) "proxied")
                                   :multiplexer-fn nil
                                   :access-log-destination nil :message-log-destination nil)))
      (hunchentoot:start acceptor)
      (unwind-protect
           (let* ((port (hunchentoot:acceptor-port acceptor))
                  (origin (format nil "http://127.0.0.1:~D" port)))
             (flet ((call (path &key (method :post) (from origin))
                      (multiple-value-bind (body status)
                          (drakma:http-request (format nil "http://127.0.0.1:~D/nodes/tok/~A" port path)
                                               :method method :proxy nil
                                               :additional-headers (when from (list (cons "Origin" from))))
                        (values (com.inuoe.jzon:parse (if (stringp body) body (trivial-utf-8:utf-8-bytes-to-string body)))
                                status))))
               (multiple-value-bind (body status)
                   (drakma:http-request (format nil "http://127.0.0.1:~D/nodes/tok/" port) :proxy nil)
                 (is (= 200 status))
                 (is (search "<title>gr8s nodes</title>" body)))
               (is (equal '("worker-1")
                          (map 'list (lambda (node) (gethash "name" node))
                               (gethash "nodes" (call "nodes" :method :get)))))
               ;; Only this dashboard's page, by POST, gets a command: it holds a join token.
               (is (= 405 (nth-value 1 (call "join?name=worker-3&ttl=900" :method :get))))
               (is (= 403 (nth-value 1 (call "join?name=worker-3&ttl=900" :from "http://evil.example"))))
               (is (= 400 (nth-value 1 (call "join?name=worker-3"))))
               (let ((join (call "join?name=worker-3&ttl=900")))
                 (is (search "--node-name worker-3" (gethash "command" join)))
                 (is (equal "amd64" (gethash "architecture" join))))
               ;; The cluster's refusal reaches the page in its words.
               (multiple-value-bind (body status) (call "join?name=worker-1&ttl=900")
                 (is (= 409 status))
                 (is (search "already in the cluster" (gethash "error" body)))))
             (let ((page (gr8s.server::dashboard-shell-html '(("nodes" "/nodes/tok/" "Nodes")) "nodes")))
               (is (search "data-src=\"/nodes/tok/\" data-traces=\"\">Nodes</button>" page))))
        (hunchentoot:stop acceptor)))))
