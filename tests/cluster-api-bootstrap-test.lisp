;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; gr8s's Cluster API bootstrap provider resources (work item C9).

(in-package #:gr8s/tests)

(in-suite gr8s)

(defparameter +gr8sconfigs-path+ "/apis/bootstrap.cluster.x-k8s.io/v1alpha1/namespaces/default/gr8sconfigs")

(test cluster-api-bootstrap-resources-follow-the-v1beta2-contract
  (with-core-api (store directory)
    (values directory)
    (is (= 404 (nth-value 1 (core-api-request
                             "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/gr8sconfigs.bootstrap.cluster.x-k8s.io")))
        "nothing is served without --cluster-api-bootstrap")
    (gr8s.controllers::ensure-cluster-api-bootstrap-resources store)
    (gr8s.controllers::ensure-cluster-api-bootstrap-resources store)
    (dolist (name '("gr8sconfigs.bootstrap.cluster.x-k8s.io" "gr8sconfigtemplates.bootstrap.cluster.x-k8s.io"))
      (let* ((crd (check-core-status 200 (format nil "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/~A" name)))
             (spec (gethash "spec" crd)))
        (is (equal "v1alpha1" (gethash "cluster.x-k8s.io/v1beta2" (gethash "labels" (gethash "metadata" crd))))
            "~A maps the v1beta2 contract to the version it serves" name)
        (is (equal "Namespaced" (gethash "scope" spec)))
        (is (equalp #("cluster-api") (gethash "categories" (gethash "names" spec))))
        (is (hash-table-p (gethash "status" (gethash "subresources" (aref (gethash "versions" spec) 0)))))))
    (is (poll-until (lambda () (eql 200 (nth-value 1 (core-api-request +gr8sconfigs-path+)))) :timeout 10)
        "GR8sConfigs are served once their CRD is established")
    (check-core-status 201 +gr8sconfigs-path+ :method :post
      :object (gr8s.resources::core-object
               "apiVersion" "bootstrap.cluster.x-k8s.io/v1alpha1" "kind" "GR8sConfig"
               "metadata" (gr8s.resources::core-object "name" "worker-0")
               "spec" (gr8s.resources::core-object)))
    ;; What the bootstrap controller (C11) will write, through the status subresource.
    (check-core-status 200 (format nil "~A/worker-0/status" +gr8sconfigs-path+) :method :patch
      :content-type "application/merge-patch+json"
      :object (gr8s.resources::core-object
               "status" (gr8s.resources::core-object
                         "dataSecretName" "worker-0"
                         "initialization" (gr8s.resources::core-object "dataSecretCreated" t))))
    (let ((status (gethash "status" (check-core-status 200 (format nil "~A/worker-0" +gr8sconfigs-path+)))))
      (is (equal "worker-0" (gethash "dataSecretName" status)))
      (is (eq t (gethash "dataSecretCreated" (gethash "initialization" status)))))
    (check-core-status 201 "/apis/bootstrap.cluster.x-k8s.io/v1alpha1/namespaces/default/gr8sconfigtemplates"
      :method :post
      :object (gr8s.resources::core-object
               "apiVersion" "bootstrap.cluster.x-k8s.io/v1alpha1" "kind" "GR8sConfigTemplate"
               "metadata" (gr8s.resources::core-object "name" "workers")
               "spec" (gr8s.resources::core-object
                       "template" (gr8s.resources::core-object "spec" (gr8s.resources::core-object)))))
    (let ((role (check-core-status 200 "/apis/rbac.authorization.k8s.io/v1/clusterroles/gr8s:cluster-api-bootstrap")))
      (is (equal "true" (gethash "cluster.x-k8s.io/aggregate-to-manager"
                                 (gethash "labels" (gethash "metadata" role))))))))

(test cluster-api-bootstrap-is-a-serve-flag
  (is (eq t (getf (parse-cli-options '("serve" "--cluster-api-bootstrap")) :cluster-api-bootstrap)))
  (is (null (getf (parse-cli-options '("serve")) :cluster-api-bootstrap))))

(defun test-bootstrap-spec (&rest pairs)
  (let ((spec (gr8s.resources::core-object
               "version" "v1.37.2-gr8s.1"
               "sha256" (gr8s.resources::core-object "amd64" (make-string 64 :initial-element #\a)
                                                     "arm64" (make-string 64 :initial-element #\b)))))
    (loop for (key value) on pairs by #'cddr do (setf (gethash key spec) value))
    spec))

(defun rendered-bootstrap (data)
  "DATA's cloud-config as parsed JSON, after checking its header."
  (is (uiop:string-prefix-p (format nil "#cloud-config~%") data))
  (com.inuoe.jzon:parse (subseq data (length (format nil "#cloud-config~%")))))

(defun bootstrap-script (config)
  (aref (aref (gethash "runcmd" config) 0) 2))

(defun bootstrap-install-arguments (script)
  "The words of INSTALL_GR8S_EXEC_ARGS in SCRIPT."
  (let* ((start (+ (search "INSTALL_GR8S_EXEC_ARGS='" script) (length "INSTALL_GR8S_EXEC_ARGS='")))
         (end (position #\' script :start start)))
    (uiop:split-string (subseq script start end) :separator '(#\Space))))

(defun argument-after (words flag)
  (second (member flag words :test #'equal)))

(test bootstrap-data-installs-a-checked-release-and-keeps-the-token-in-a-private-file
  (with-temporary-pki (pki path)
    (let* ((token (gr8s.security::create-join-token pki "machine-0"))
           (pin (gr8s.security::cluster-pki-ca-fingerprint pki))
           (data (gr8s.controllers::render-bootstrap-data
                  (test-bootstrap-spec "cloudProvider" "external" "agentArgs" #("--kubelet-port" "10250"))
                  :node-name "machine-0" :token token :ca-pin pin
                  :servers '("10.0.0.10:7443" "10.0.0.11:7443")))
           (config (rendered-bootstrap data))
           (file (aref (gethash "write_files" config) 0))
           (script (bootstrap-script config))
           (words (bootstrap-install-arguments script)))
      (is (equal "/run/gr8s/join-token" (gethash "path" file)))
      (is (equal "0600" (gethash "permissions" file)))
      (is (equal token (gethash "content" file)))
      (is (= 1 (count-matches token data)) "the token appears once, in its private file")
      (is (search "sha256sum -c -" script))
      (is (< (search "sha256sum -c -" script) (search "tar -xzf" script) (search "install.sh" script))
          "the tarball is checked before anything from it runs")
      (is (search (make-string 64 :initial-element #\a) script))
      (is (search "INSTALL_GR8S_TOKEN_FILE='/run/gr8s/join-token'" script))
      (is (uiop:string-suffix-p (string-right-trim '(#\Newline) script)
                                "touch '/run/cluster-api/bootstrap-success.complete'")
          "the sentinel file is created last, after install.sh succeeded")
      (is (equal "agent" (first words)))
      (is (equal "10.0.0.10:7443,10.0.0.11:7443" (argument-after words "--server")))
      (is (equal "machine-0" (argument-after words "--node-name")))
      (is (equal pin (argument-after words "--ca-pin")))
      (is (equal "auto" (argument-after words "--provider-id")))
      (is (equal "external" (argument-after words "--cloud-provider")))
      (is (equal "node.cluster.x-k8s.io/uninitialized:NoSchedule" (argument-after words "--register-with-taints")))
      (is (equal "10250" (argument-after words "--kubelet-port")))
      ;; Checked from a file, as the suite's other subprocesses are fed: no Lisp
      ;; stream is copied to the child's stdin.
      (let ((file (merge-pathnames "bootstrap-script.sh" path)))
        (with-open-file (out file :direction :output :if-exists :supersede)
          (write-string script out))
        (is (zerop (nth-value 2 (uiop:run-program (list "sh" "-n" (namestring file))
                                                  :ignore-error-status t)))
            "the script is valid sh")))))

(defun count-matches (needle haystack)
  (loop with start = 0 for found = (search needle haystack :start2 start)
        while found count t do (setf start (1+ found))))

(test bootstrap-data-refuses-an-invalid-spec
  (with-temporary-pki (pki path)
    (assert path)
    (let ((token (gr8s.security::create-join-token pki "machine-0"))
          (pin (gr8s.security::cluster-pki-ca-fingerprint pki)))
      (flet ((refused-p (spec &key (node-name "machine-0"))
               (handler-case
                   (progn (gr8s.controllers::render-bootstrap-data
                           spec :node-name node-name :token token :ca-pin pin :servers '("10.0.0.10:7443"))
                          nil)
                 (gr8s.model::kubernetes-error (condition)
                   (eql 422 (gr8s.model::kubernetes-error-status-code condition))))))
        (dolist (spec (list (test-bootstrap-spec "version" "v")
                            (test-bootstrap-spec "version" "v1.0;reboot")
                            (test-bootstrap-spec "sha256" (gr8s.resources::core-object "amd64" "abc"))
                            (test-bootstrap-spec "sha256" (gr8s.resources::core-object "riscv64" (make-string 64 :initial-element #\a)))
                            (test-bootstrap-spec "releaseBase" "http://example.com/releases")
                            (test-bootstrap-spec "agentArgs" #("--token" "x"))
                            (test-bootstrap-spec "agentArgs" #("--flag" "two words"))
                            (test-bootstrap-spec "agentArgs" #("$(reboot)"))
                            (test-bootstrap-spec "cloudProvider" "aws")
                            (test-bootstrap-spec "registerWithTaints" #("k=v:Sometimes"))))
          (is-true (refused-p spec) "refused: ~S" (com.inuoe.jzon:stringify spec)))
        (is-true (refused-p (test-bootstrap-spec) :node-name "Machine_0"))
        (is (not (search "--register-with-taints"
                         (gr8s.controllers::render-bootstrap-data
                          (test-bootstrap-spec "registerWithTaints" #())
                          :node-name "machine-0" :token token :ca-pin pin :servers '("10.0.0.10:7443"))))
            "an empty list registers with no taints")))))

(test a-node-enrolls-with-what-its-bootstrap-data-holds
  (with-temporary-store (store path)
    (let* ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "pki/" path)))
           (server (gr8s.apiserver::start-node-grpc-server
                    store :host "127.0.0.1" :port 0 :pki pki
                    :cluster-pod-cidr "10.96.0.0/12" :node-prefix 20))
           (port (gr8s.apiserver::node-grpc-server-port server))
           (directory (merge-pathnames "machine-0/" path)))
      (unwind-protect
           (let* ((config (rendered-bootstrap
                           (gr8s.controllers::render-bootstrap-data
                            (test-bootstrap-spec)
                            :node-name "machine-0"
                            :token (gr8s.security::create-join-token pki "machine-0" :ttl 600)
                            :ca-pin (gr8s.security::cluster-pki-ca-fingerprint pki)
                            :servers (list (format nil "127.0.0.1:~D" port)))))
                  (words (bootstrap-install-arguments (bootstrap-script config)))
                  (server-address (argument-after words "--server"))
                  (colon (position #\: server-address)))
             (gr8s.agent::enroll-node-over-grpc
              (subseq server-address 0 colon) (parse-integer server-address :start (1+ colon))
              (argument-after words "--node-name")
              (gethash "content" (aref (gethash "write_files" config) 0))
              (argument-after words "--ca-pin")
              (merge-pathnames "node.key" directory) (merge-pathnames "node.crt" directory)
              (merge-pathnames "ca.crt" directory))
             (is (gr8s.controllers::get-node store "machine-0")))
        (gr8s.apiserver::stop-node-grpc-server server)))))

(defun post-gr8s-config (name &key (machine name) spec annotations)
  (check-core-status 201 +gr8sconfigs-path+ :method :post
    :object (gr8s.resources::core-object
             "apiVersion" "bootstrap.cluster.x-k8s.io/v1alpha1" "kind" "GR8sConfig"
             "metadata" (let ((metadata (gr8s.resources::core-object
                                         "name" name
                                         "labels" (gr8s.resources::core-object "cluster.x-k8s.io/cluster-name" "prod"))))
                          (when machine
                            (setf (gethash "ownerReferences" metadata)
                                  (vector (gr8s.resources::core-object
                                           "apiVersion" "cluster.x-k8s.io/v1beta2" "kind" "Machine"
                                           "name" machine "uid" (format nil "uid-~A" machine)))))
                          (when annotations (setf (gethash "annotations" metadata) annotations))
                          metadata)
             "spec" (or spec (test-bootstrap-spec)))))

(defun gr8s-config-status (name)
  (gethash "status" (check-core-status 200 (format nil "~A/~A" +gr8sconfigs-path+ name)) (gr8s.resources::core-object)))

(defun gr8s-config-condition-reason (name)
  (let ((conditions (gethash "conditions" (gr8s-config-status name))))
    (and conditions (plusp (length conditions)) (gethash "reason" (aref conditions 0)))))

(defun token-files (pki)
  (directory (merge-pathnames "*.json" (gr8s.security::cluster-pki-token-directory pki))))

(test the-bootstrap-controller-writes-a-machines-data-secret-once
  (with-core-api (store directory)
    (let ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "pki/" directory)))
          (endpoints (lambda () '("10.0.0.10:7443"))))
      (gr8s.controllers::ensure-cluster-api-bootstrap-resources store)
      (assert (poll-until (lambda () (eql 200 (nth-value 1 (core-api-request +gr8sconfigs-path+)))) :timeout 10))
      (post-gr8s-config "machine-0")
      (gr8s.controllers::reconcile-gr8s-configs store pki endpoints)
      (let* ((secret (check-core-status 200 "/api/v1/namespaces/default/secrets/machine-0"))
             (metadata (gethash "metadata" secret))
             (data (gethash "data" secret))
             (value (trivial-utf-8:utf-8-bytes-to-string (ag-grpc:base64-decode (gethash "value" data))))
             (owner (aref (gethash "ownerReferences" metadata) 0))
             (identifier (gethash "bootstrap.gr8s.io/join-token-id" (gethash "annotations" metadata)))
             (record (gr8s.security::load-token-record pki identifier))
             (status (gr8s-config-status "machine-0")))
        (is (equal "cluster.x-k8s.io/secret" (gethash "type" secret)))
        (is (equal "prod" (gethash "cluster.x-k8s.io/cluster-name" (gethash "labels" metadata))))
        (is (equal "GR8sConfig" (gethash "kind" owner)))
        (is (eq t (gethash "controller" owner)))
        (is (equal "cloud-config" (trivial-utf-8:utf-8-bytes-to-string
                                   (ag-grpc:base64-decode (gethash "format" data)))))
        (is (uiop:string-prefix-p "#cloud-config" value))
        (is (search "--node-name machine-0" value))
        (is (search "10.0.0.10:7443" value))
        (is (equal "machine-0" (gethash "nodeName" record)) "the token is the Machine's")
        (is (integerp (gethash "expiresAt" record)))
        (is (equal "machine-0" (gethash "dataSecretName" status)))
        (is (eq t (gethash "dataSecretCreated" (gethash "initialization" status))))
        (is (eq t (gethash "ready" status)) "the v1beta1 contract's signal too")
        (is (equal "Ready" (gr8s-config-condition-reason "machine-0")))
        (is (null (search identifier (com.inuoe.jzon:stringify status))) "no token in status"))
      (gr8s.controllers::reconcile-gr8s-configs store pki endpoints)
      (is (= 1 (length (token-files pki))) "a second pass issues no second token"))))

(test the-bootstrap-controller-issues-no-token-it-cannot-deliver
  (with-core-api (store directory)
    (let ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "pki/" directory)))
          (endpoints (lambda () '("10.0.0.10:7443"))))
      (gr8s.controllers::ensure-cluster-api-bootstrap-resources store)
      (assert (poll-until (lambda () (eql 200 (nth-value 1 (core-api-request +gr8sconfigs-path+)))) :timeout 10))
      (post-gr8s-config "paused" :annotations (gr8s.resources::core-object "cluster.x-k8s.io/paused" ""))
      (post-gr8s-config "unowned" :machine nil)
      (post-gr8s-config "invalid" :spec (test-bootstrap-spec "version" "v"))
      (gr8s.controllers::reconcile-gr8s-configs store pki endpoints)
      (is (equal "InvalidSpec" (gr8s-config-condition-reason "invalid")))
      (dolist (name '("paused" "unowned" "invalid"))
        (is (= 404 (nth-value 1 (core-api-request (format nil "/api/v1/namespaces/default/secrets/~A" name))))
            "~A gets no Secret" name))
      (is (null (token-files pki)) "no token was issued for any of them")
      ;; No endpoint machines can reach.
      (post-gr8s-config "unreachable")
      (gr8s.controllers::reconcile-gr8s-configs store pki (lambda () nil))
      (is (equal "NoControlPlaneEndpoint" (gr8s-config-condition-reason "unreachable")))
      (is (null (token-files pki)))
      ;; Someone else's Secret by the same name is never overwritten.
      (check-core-status 201 "/api/v1/namespaces/default/secrets" :method :post
        :object (gr8s.resources::core-object
                 "apiVersion" "v1" "kind" "Secret"
                 "metadata" (gr8s.resources::core-object "name" "taken")
                 "stringData" (gr8s.resources::core-object "mine" "keep")))
      (post-gr8s-config "taken")
      (gr8s.controllers::reconcile-gr8s-configs store pki (lambda () '("10.0.0.10:7443")))
      (is (equal "SecretConflict" (gr8s-config-condition-reason "taken")))
      (is (equal '("mine")
                 (alexandria:hash-table-keys
                  (gethash "data" (check-core-status 200 "/api/v1/namespaces/default/secrets/taken")))))
      ;; (Now there are endpoints, "unreachable" got its token too.)
      (let ((records (remove "taken" (mapcar #'com.inuoe.jzon:parse (token-files pki))
                             :key (lambda (record) (gethash "nodeName" record)) :test-not #'equal)))
        (is (= 1 (length records)))
        (is (equal "revoked" (gethash "state" (first records))) "the token issued for it was revoked")))))

(defun machine-token-identifier (store name)
  (gethash "bootstrap.gr8s.io/join-token-id"
           (gethash "annotations" (gethash "metadata" (gr8s.resources::get-core-resource
                                                       store "secrets" "default" name)))))

(test the-bootstrap-controller-revokes-a-deleted-configs-unused-token
  (with-core-api (store directory)
    (let ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "pki/" directory)))
          (endpoints (lambda () '("10.0.0.10:7443"))))
      (gr8s.controllers::ensure-cluster-api-bootstrap-resources store)
      (assert (poll-until (lambda () (eql 200 (nth-value 1 (core-api-request +gr8sconfigs-path+)))) :timeout 10))
      (post-gr8s-config "machine-1")
      (gr8s.controllers::reconcile-gr8s-configs store pki endpoints)
      (let ((identifier (machine-token-identifier store "machine-1"))
            (path (format nil "~A/machine-1" +gr8sconfigs-path+)))
        (is (equalp #("bootstrap.gr8s.io/join-token")
                    (gethash "finalizers" (gethash "metadata" (check-core-status 200 path)))))
        (check-core-status 200 path :method :delete)
        (is (gethash "deletionTimestamp" (gethash "metadata" (check-core-status 200 path)))
            "the finalizer holds it until the token is revoked")
        (gr8s.controllers::reconcile-gr8s-configs store pki endpoints)
        (is (equal "revoked" (gethash "state" (gr8s.security::load-token-record pki identifier))))
        (is (poll-until (lambda () (eql 404 (nth-value 1 (core-api-request path)))) :timeout 10)
            "then it goes")))))

(test the-bootstrap-controller-extends-a-token-until-its-node-registers
  (with-core-api (store directory)
    (let ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "pki/" directory)))
          (endpoints (lambda () '("10.0.0.10:7443"))))
      (gr8s.controllers::ensure-cluster-api-bootstrap-resources store)
      (assert (poll-until (lambda () (eql 200 (nth-value 1 (core-api-request +gr8sconfigs-path+)))) :timeout 10))
      (post-gr8s-config "machine-2")
      (gr8s.controllers::reconcile-gr8s-configs store pki endpoints)
      (let* ((identifier (machine-token-identifier store "machine-2"))
             (token-expiry (lambda () (gethash "expiresAt" (gr8s.security::load-token-record pki identifier))))
             (soon (lambda () (multiple-value-bind (record path) (gr8s.security::load-token-record pki identifier)
                                (setf (gethash "expiresAt" record) (+ (get-universal-time) 600))
                                (gr8s.security::write-token-record-state path record "unused")))))
        (let ((issued (funcall token-expiry)))
          (gr8s.controllers::reconcile-gr8s-configs store pki endpoints)
          (is (= issued (funcall token-expiry)) "a fresh token isn't extended"))
        (funcall soon)
        (gr8s.controllers::reconcile-gr8s-configs store pki endpoints)
        (is (> (funcall token-expiry) (+ (get-universal-time) 3600))
            "a token near expiry is extended while the machine hasn't joined")
        (is (equal identifier (machine-token-identifier store "machine-2"))
            "it is the same token: the machine may already have booted with it")
        (gr8s.controllers::register-node
         store (gr8s.model::make-node-record :id "m2" :name "machine-2" :pod-cidr "10.88.2.0/24"))
        (funcall soon)
        (gr8s.controllers::reconcile-gr8s-configs store pki endpoints)
        (is (< (funcall token-expiry) (+ (get-universal-time) 700))
            "once the Node registered, nothing is extended")))))
