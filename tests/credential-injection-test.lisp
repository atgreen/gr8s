;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Prove credential injection's model and control plane (podster-wv1w.3): the
;;;; SecurityProfile subset gr8s accepts and refuses, which rule matches a request,
;;;; how a credential is found and rendered, which Pods a profile selects and which
;;;; Secrets their assignments may carry, and the egress CA and its trust bundle.

(in-package #:gr8s/tests)
(def-suite credential-injection :in gr8s)
(in-suite credential-injection)

(defparameter +ci-profile-json+
  "{\"apiVersion\":\"agents.kruise.io/v1alpha1\",\"kind\":\"SecurityProfile\",
    \"metadata\":{\"name\":\"claude-anthropic\",\"namespace\":\"gr8\"},
    \"spec\":{\"selector\":{\"matchLabels\":{\"gr8s.io/gr8-command\":\"claude\"}},
      \"rules\":[{\"name\":\"anthropic-api-key\",
        \"match\":[{\"domains\":[\"api.anthropic.com\"],\"schemes\":[\"https\"],
                    \"paths\":[{\"type\":\"Prefix\",\"value\":\"/v1/\"}],\"methods\":[\"POST\",\"GET\"]}],
        \"actions\":{\"tokenTransformation\":{\"type\":\"ApiKey\",\"failStrategy\":\"Block\",
          \"credentialRef\":{\"secret\":{\"name\":\"anthropic\"}},
          \"apiKey\":{\"targetHeaders\":{\"names\":[\"x-api-key\"]},\"value\":{\"template\":\"{{ .Token }}\"}}}}}]}}")

(defun ci-normalize (json)
  (gr8s.resources::normalize-core-resource "securityprofiles" (com.inuoe.jzon:parse json) "gr8" nil nil))

(test ci-security-profile-accepts-the-subset-gr8s-implements
  (let ((object (ci-normalize +ci-profile-json+)))
    (is (equal "SecurityProfile" (gethash "kind" object)))
    (is (equal "agents.kruise.io/v1alpha1" (gethash "apiVersion" object))))
  (flet ((variant (from to)
           (let ((text (cl-ppcre:regex-replace (cl-ppcre:quote-meta-chars from) +ci-profile-json+ to)))
             (assert (string/= text +ci-profile-json+) () "fixture does not contain ~S" from)
             text)))
    (dolist (bad (list (variant "\"type\":\"ApiKey\"" "\"type\":\"OAuth\"")
                       (variant "\"failStrategy\":\"Block\"" "\"failStrategy\":\"Allow\"")
                       (variant "{{ .Token }}" "{{ .Header.foo }}")
                       (variant "{{ .Token }}" "static")
                       (variant "\"api.anthropic.com\"" "\"not a host\"")
                       (variant "\"schemes\":[\"https\"]" "\"schemes\":[\"ftp\"]")
                       (variant "\"value\":\"/v1/\"" "\"value\":\"v1\"")
                       (variant "\"names\":[\"x-api-key\"]" "\"names\":[\"bad header\"]")
                       (variant "\"tokenTransformation\"" "\"headerManipulation\"")
                       (variant "\"credentialRef\":{\"secret\":{\"name\":\"anthropic\"}}"
                                "\"credentialRef\":{\"credentialProvider\":{\"name\":\"vault\"}}")))
      (signals gr8s.resources::kubernetes-error (ci-normalize bad)))))

(defun ci-rules ()
  (let ((profiles (gr8s.network::security-profile-specs-from-objects
                   (list (com.inuoe.jzon:parse +ci-profile-json+)))))
    (values (gr8s.network::pod-injection-rules
             (gr8s.network::make-np-pod :name "agent" :namespace "gr8"
                                        :labels (gr8s.network::np-labels "gr8s.io/gr8-command" "claude"))
             profiles)
            profiles)))

(test ci-a-rule-matches-by-host-scheme-method-and-path
  (let ((rules (ci-rules)))
    (is (= 1 (length rules)))
    (is-true (gr8s.network::injection-host-p rules "api.anthropic.com"))
    (is-false (gr8s.network::injection-host-p rules "platform.claude.com"))
    (flet ((match (scheme method path)
             (gr8s.network::matching-injection-rule rules "api.anthropic.com" scheme method path)))
      (is (not (null (match "https" "post" "/v1/messages?beta=true"))))
      (is (null (match "http" "POST" "/v1/messages")))
      (is (null (match "https" "DELETE" "/v1/messages")))
      (is (null (match "https" "POST" "/v2/messages"))))))

(test ci-a-profile-selects-pods-in-its-namespace-by-label
  (multiple-value-bind (rules profiles) (ci-rules)
    (declare (ignore rules))
    (is (equal '("anthropic") (gr8s.network::security-profile-secret-names
                               profiles "gr8" (gr8s.network::np-labels "gr8s.io/gr8-command" "claude"))))
    (is (null (gr8s.network::security-profile-secret-names
               profiles "prod" (gr8s.network::np-labels "gr8s.io/gr8-command" "claude"))))
    (is (null (gr8s.network::security-profile-secret-names
               profiles "gr8" (gr8s.network::np-labels "gr8s.io/gr8-command" "ping"))))))

(test ci-the-credential-comes-from-the-secret-and-renders-into-the-template
  (let ((one (com.inuoe.jzon:parse "{\"data\":{\"apiKey\":\"c2stYW50LXJlYWw=\"}}"))
        (two (com.inuoe.jzon:parse "{\"data\":{\"a\":\"eA==\",\"b\":\"eQ==\"}}")))
    (is (equal "sk-ant-real" (gr8s.network::secret-credential one nil)))
    (is (equal "y" (gr8s.network::secret-credential two "b")))
    ;; Two keys and none named: no single answer, so no credential.
    (is (null (gr8s.network::secret-credential two nil)))
    (is (null (gr8s.network::secret-credential two "c"))))
  (is (equal "Bearer sk-1" (gr8s.network::render-injection-value "Bearer {{ .Token }}" "sk-1")))
  (is (equal "sk-$1\\x" (gr8s.network::render-injection-value "{{.Token}}" "sk-$1\\x"))))

(test ci-the-control-plane-creates-the-egress-ca-and-its-trust-bundle
  (with-temporary-store (store path)
    (values path)
    (gr8s.resources::create-core-resource store "namespaces"
                                          (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "kube-system")) nil)
    (gr8s.controllers::ensure-egress-ca store)
    (let ((secret (gr8s.resources::get-core-resource store "secrets" "kube-system" "gr8s-egress-ca"))
          (bundle (gr8s.resources::get-core-resource store "clustertrustbundles" nil "gr8s-egress")))
      (is (equal "kubernetes.io/tls" (gethash "type" secret)))
      (is (search "BEGIN CERTIFICATE" (gethash "trustBundle" (gethash "spec" bundle))))
      ;; The node can sign leaves with it.
      (multiple-value-bind (key certificate) (gr8s.controllers::egress-ca-material store)
        (let ((chain (funcall (gr8s.controllers::make-egress-leaf-minter key certificate) "api.anthropic.com")))
          (is (member "api.anthropic.com" (pure-tls::certificate-dns-names (first chain)) :test #'equal))))
      ;; Idempotent: a second pass keeps the same CA.
      (gr8s.controllers::ensure-egress-ca store)
      (is (equalp (gethash "data" secret)
                  (gethash "data" (gr8s.resources::get-core-resource store "secrets" "kube-system" "gr8s-egress-ca")))))))

(test ci-only-a-selected-pods-assignment-carries-the-profiles-secret
  (with-temporary-store (store path)
    (values path)
    (gr8s.resources::create-core-resource store "namespaces"
                                          (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "gr8")) nil)
    (gr8s.resources::create-core-resource
     store "secrets" (com.inuoe.jzon:parse "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"name\":\"anthropic\",\"namespace\":\"gr8\"},
                                             \"data\":{\"apiKey\":\"c2stYW50LXJlYWw=\"}}")
     "gr8")
    (gr8s.resources::create-core-resource store "securityprofiles" (com.inuoe.jzon:parse +ci-profile-json+) "gr8")
    (flet ((pod (name command)
             (create-pod store (parse-pod (format nil "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",
                 \"metadata\":{\"name\":\"~A\",\"namespace\":\"gr8\",\"labels\":{\"gr8s.io/gr8-command\":\"~A\"}},
                 \"spec\":{\"containers\":[{\"name\":\"c\",\"image\":\"busybox\"}]}}" name command)))))
      (let ((claude (pod "claude-1" "claude")) (ping (pod "ping-1" "ping")))
        (flet ((secret-names (pod)
                 (loop for object in (gr8s.kubelet::pod-referenced-resource-objects store pod)
                       when (equal "Secret" (gethash "kind" object))
                         collect (gethash "name" (gethash "metadata" object)))))
          (is (equal '("anthropic") (secret-names claude)))
          (is (null (secret-names ping))))
        ;; The node accepts it for the selected Pod only.
        (let ((gr8s.kubelet::*assignment-security-profiles*
                (gr8s.network::security-profile-specs-from-objects
                 (list (com.inuoe.jzon:parse +ci-profile-json+)))))
          (is (equal '("anthropic") (gr8s.kubelet::pod-security-profile-secret-names
                                     gr8s.kubelet::*assignment-security-profiles* claude)))
          (is (null (gr8s.kubelet::pod-security-profile-secret-names
                     gr8s.kubelet::*assignment-security-profiles* ping))))))))

(test ci-sandbox-profiles-grant-only-paths-under-home
  (flet ((normalize (spec)
           (gr8s.resources::normalize-core-resource
            "sandboxprofiles"
            (com.inuoe.jzon:parse (format nil "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"SandboxProfile\",
                                                \"metadata\":{\"name\":\"claude\"},\"spec\":~A}" spec))
            nil "claude" nil)))
    (is (equal "SandboxProfile"
               (gethash "kind" (normalize "{\"commands\":[\"claude\"],
                  \"home\":{\"readWrite\":[\".claude\",\".claude.json\"],\"readOnly\":[\".gitconfig\",\".config/git\"]},
                  \"env\":{\"ANTHROPIC_API_KEY\":\"gr8s-injected\"}}"))))
    (dolist (bad '("{\"commands\":[]}"
                   "{\"commands\":[\"/usr/bin/claude\"]}"
                   "{\"commands\":[\"claude\"],\"home\":{\"readWrite\":[\"/etc\"]}}"
                   "{\"commands\":[\"claude\"],\"home\":{\"readOnly\":[\"../other\"]}}"
                   "{\"commands\":[\"claude\"],\"home\":{\"readOnly\":[\".ssh/../../x\"]}}"
                   "{\"commands\":[\"claude\"],\"env\":{\"BAD-NAME\":\"x\"}}"
                   "{\"commands\":[\"claude\"],\"mounts\":[]}"))
      (signals gr8s.resources::kubernetes-error (normalize bad)))))

(test ci-sandbox-profiles-may-name-placeholder-credential-files
  (is (equal "SandboxProfile"
             (gethash "kind" (gr8s.resources::normalize-core-resource
                              "sandboxprofiles"
                              (com.inuoe.jzon:parse "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"SandboxProfile\",
                                 \"metadata\":{\"name\":\"claude\"},
                                 \"spec\":{\"commands\":[\"claude\"],\"home\":{\"placeholders\":[\".claude/.credentials.json\"]}}}")
                              nil "claude" nil))))
  (signals gr8s.resources::kubernetes-error
    (gr8s.resources::normalize-core-resource
     "sandboxprofiles"
     (com.inuoe.jzon:parse "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"SandboxProfile\",
        \"metadata\":{\"name\":\"claude\"},\"spec\":{\"commands\":[\"claude\"],\"home\":{\"placeholders\":[\"/etc/shadow\"]}}}")
     nil "claude" nil)))

(defparameter +ci-login-security-profile+ "{\"apiVersion\":\"agents.kruise.io/v1alpha1\",\"kind\":\"SecurityProfile\",\"metadata\":{\"labels\":{\"app.kubernetes.io/managed-by\":\"gr8\"},\"name\":\"login-claude\",\"namespace\":\"gr8\"},\"spec\":{\"rules\":[{\"actions\":{\"tokenTransformation\":{\"credentialRef\":{\"secret\":{\"name\":\"login-claude\"}},\"failStrategy\":\"Block\",\"type\":\"OAuthRefresh\"}},\"match\":[{\"domains\":[\"platform.claude.com\"],\"methods\":[\"POST\"],\"paths\":[{\"type\":\"Prefix\",\"value\":\"/v1/oauth/token\"}],\"schemes\":[\"https\"]}],\"name\":\"claude-refresh\"},{\"actions\":{\"tokenTransformation\":{\"apiKey\":{\"targetHeaders\":{\"names\":[\"authorization\"]},\"value\":{\"template\":\"Bearer {{ .Token }}\"}},\"credentialRef\":{\"secret\":{\"key\":\"accessToken\",\"name\":\"login-claude\"}},\"failStrategy\":\"Block\",\"type\":\"ApiKey\"}},\"match\":[{\"domains\":[\"api.anthropic.com\"],\"schemes\":[\"https\"]}],\"name\":\"claude\"}],\"selector\":{\"matchExpressions\":[{\"key\":\"gr8s.io/gr8-command\",\"operator\":\"In\",\"values\":[\"claude\"]}]}}}")

(test ci-the-objects-gr8-login-applies-are-valid
  ;; Emitted by gr8's TestEmitLoginProfiles (internal/client/logins.go in github.com/atgreen/gr8).
  (is (equal "SecurityProfile"
             (gethash "kind" (gr8s.resources::normalize-core-resource
                              "securityprofiles" (com.inuoe.jzon:parse +ci-login-security-profile+) "gr8" nil nil))))
  ;; The refresh rule comes first, so the inject rule for the same hosts can't take
  ;; the token request; the bearer template renders the Secret's accessToken.
  (destructuring-bind (refresh rule)
      (gr8s.network::security-profile-spec-rules
       (first (gr8s.network::security-profile-specs-from-objects
               (list (com.inuoe.jzon:parse +ci-login-security-profile+)))))
    (is (eq :oauth-refresh (gr8s.network::injection-rule-kind refresh)))
    (is (equal "accessToken" (gr8s.network::injection-rule-secret-key rule)))
    (is (equal "Bearer t" (gr8s.network::render-injection-value (gr8s.network::injection-rule-template rule) "t")))))

;;; podster-wv1w.11: how the node egress proxy inspects a gr8 command's egress.

(defun ci-sandbox-profile (name commands &optional egress)
  (com.inuoe.jzon:parse
   (format nil "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"SandboxProfile\",\"metadata\":{\"name\":~S},
                 \"spec\":{\"commands\":[~{~S~^,~}]~@[,\"egress\":~A~]}}" name commands egress)))

(test ci-sandbox-profiles-say-how-egress-is-inspected
  (flet ((normalize (egress)
           (gr8s.resources::normalize-core-resource "sandboxprofiles" (ci-sandbox-profile "x" '("x") egress)
                                                    nil "x" nil)))
    (is (normalize "{\"tls\":\"Passthrough\",\"enforcement\":\"Audit\",\"passthroughHosts\":[\"pinned.example.com\",\"*.corp.example\"]}"))
    (dolist (bad '("{\"tls\":\"Sometimes\"}" "{\"enforcement\":\"enforce\"}" "{\"passthroughHosts\":[\"https://x\"]}"
                   "{\"passthroughHosts\":\"x.example\"}" "{\"inspect\":true}" "[]"))
      (signals gr8s.resources::kubernetes-error (normalize bad)))))

(test ci-a-gr8-sandbox-is-terminated-unless-its-profile-says-otherwise
  (let ((claude (gr8s.network::make-np-pod :name "gr8-claude-x" :namespace "gr8"
                                           :labels (gr8s.network::np-labels "gr8s.io/gr8-command" "claude")))
        (web (gr8s.network::make-np-pod :name "web" :namespace "prod" :labels (gr8s.network::np-labels "app" "web"))))
    (flet ((inspection (profiles &optional (host "api.anthropic.com"))
             (gr8s.network::gr8-sandbox-inspection claude profiles host)))
      ;; No profile: terminated and enforced.
      (is (equal '(:enforcement :enforce) (inspection '())))
      (is (equal '(:enforcement :audit)
                 (inspection (list (ci-sandbox-profile "claude" '("claude") "{\"enforcement\":\"Audit\"}")))))
      (is (null (inspection (list (ci-sandbox-profile "claude" '("claude") "{\"tls\":\"Passthrough\"}")))))
      (let ((pinned (list (ci-sandbox-profile "claude" '("claude") "{\"passthroughHosts\":[\"*.pinned.example\"]}"))))
        (is (null (inspection pinned "api.pinned.example")))
        (is (equal '(:enforcement :enforce) (inspection pinned))))
      ;; Another command's profile, or the later of two by name, doesn't apply.
      (is (equal '(:enforcement :enforce)
                 (inspection (list (ci-sandbox-profile "ping" '("ping") "{\"tls\":\"Passthrough\"}")))))
      (is (null (inspection (list (ci-sandbox-profile "b" '("claude") "{\"tls\":\"Terminate\"}")
                                  (ci-sandbox-profile "a" '("claude") "{\"tls\":\"Passthrough\"}"))))))
    ;; Only gr8 sandboxes are inspected.
    (is (null (gr8s.network::gr8-sandbox-inspection web '() "api.anthropic.com")))))

(test ci-a-node-sees-only-a-sandbox-profiles-commands-and-egress
  (let* ((profile (ci-sandbox-profile "claude" '("claude") "{\"enforcement\":\"Audit\"}"))
         (public (progn
                   (setf (gethash "home" (gethash "spec" profile)) (gr8s.resources::core-object "readWrite" #(".claude"))
                         (gethash "env" (gethash "spec" profile)) (gr8s.resources::core-object "KEY" "gr8s-injected"))
                   (gr8s.kubelet::service-discovery-public-object profile)))
         (spec (gethash "spec" public)))
    (is (equal "gr8.gr8s.io/v1alpha1" (gethash "apiVersion" public)))
    (is (equal '("claude") (coerce (gethash "commands" spec) 'list)))
    (is (equal "Audit" (gethash "enforcement" (gethash "egress" spec))))
    (is (null (gethash "home" spec)))
    (is (null (gethash "env" spec)))
    ;; And decodes back as the cluster-scoped resource it is.
    (destructuring-bind (key . object)
        (gr8s.kubelet::decode-service-discovery-entry (gr8s.resources:stringify-to-utf-8-bytes public))
      (is (equal "sandboxprofiles" (first key)))
      (is (equal "SandboxProfile" (gethash "kind" object))))))

(test ci-a-namespaces-own-sandbox-profile-wins
  (let ((labels (make-hash-table :test #'equal))
        (profiles (list (ci-sandbox-profile "all" '("claude") "{\"enforcement\":\"Enforce\"}")
                        (let ((profile (ci-sandbox-profile "team-a" '("claude") "{\"enforcement\":\"Audit\"}")))
                          (setf (gethash "namespaceSelector" (gethash "spec" profile))
                                (com.inuoe.jzon:parse "{\"matchLabels\":{\"team\":\"a\"}}"))
                          profile))))
    (setf (gethash "team-a" labels) (gr8s.network::np-labels "team" "a" "kubernetes.io/metadata.name" "team-a")
          (gethash "prod" labels) (gr8s.network::np-labels "kubernetes.io/metadata.name" "prod"))
    (flet ((enforcement (namespace)
             (getf (gr8s.network::gr8-sandbox-inspection
                    (gr8s.network::make-np-pod :name "gr8-claude-x" :namespace namespace
                                               :labels (gr8s.network::np-labels "gr8s.io/gr8-command" "claude"))
                    profiles "api.anthropic.com" labels)
                   :enforcement)))
      (is (eq :audit (enforcement "team-a")))
      (is (eq :enforce (enforcement "prod")))
      ;; A namespace the node knows nothing of matches no selector.
      (is (eq :enforce (enforcement "elsewhere")))))
  (is (gr8s.resources::normalize-core-resource
       "sandboxprofiles"
       (com.inuoe.jzon:parse "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"SandboxProfile\",\"metadata\":{\"name\":\"x\"},
          \"spec\":{\"commands\":[\"x\"],\"namespaceSelector\":{\"matchExpressions\":[{\"key\":\"team\",\"operator\":\"In\",\"values\":[\"a\"]}]}}}")
       nil "x" nil))
  (signals gr8s.resources::kubernetes-error
    (gr8s.resources::normalize-core-resource
     "sandboxprofiles"
     (com.inuoe.jzon:parse "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"SandboxProfile\",\"metadata\":{\"name\":\"x\"},
        \"spec\":{\"commands\":[\"x\"],\"namespaceSelector\":{\"matchLabels\":{\"team\":\"a\"},\"bogus\":1}}}")
     nil "x" nil)))

(test ci-a-pods-credentials-are-bound-to-its-rules-hosts
  (multiple-value-bind (rules profiles) (ci-rules)
    (declare (ignore rules))
    (is (equal '("api.anthropic.com")
               (gr8s.network::pod-credential-hosts
                (gr8s.network::make-np-pod :name "agent" :namespace "gr8"
                                           :labels (gr8s.network::np-labels "gr8s.io/gr8-command" "claude"))
                profiles)))
    (is (null (gr8s.network::pod-credential-hosts
               (gr8s.network::make-np-pod :name "web" :namespace "gr8" :labels (gr8s.network::np-labels "app" "web"))
               profiles)))))

;;; podster-kn03: the proxy handles the OAuth refresh exchange, and the node writes the
;;; tokens it returns back to the Secret.

(defun ci-refresh-profile ()
  (com.inuoe.jzon:parse +ci-login-security-profile+))

(test ci-an-oauth-refresh-rule-is-validated-and-parsed
  (is (gr8s.resources::normalize-core-resource "securityprofiles" (ci-refresh-profile) "gr8" nil nil))
  (let ((rule (find :oauth-refresh
                    (gr8s.network::security-profile-spec-rules
                     (first (gr8s.network::security-profile-specs-from-objects (list (ci-refresh-profile)))))
                    :key #'gr8s.network::injection-rule-kind)))
    (is (equal "login-claude" (gr8s.network::injection-rule-secret-name rule)))
    (is (equal "accessToken" (gr8s.network::injection-rule-access-token-key rule)))
    (is (equal "refreshToken" (gr8s.network::injection-rule-refresh-token-key rule)))
    (is (equal '("platform.claude.com") (gr8s.network::injection-rule-domains rule)))
    (is (null (gr8s.network::injection-rule-headers rule))))
  (flet ((with-transformation (json)
           (gr8s.resources::normalize-core-resource
            "securityprofiles"
            (com.inuoe.jzon:parse
             (format nil "{\"apiVersion\":\"agents.kruise.io/v1alpha1\",\"kind\":\"SecurityProfile\",\"metadata\":{\"name\":\"p\",\"namespace\":\"gr8\"},
               \"spec\":{\"selector\":{},\"rules\":[{\"name\":\"r\",\"match\":[{\"domains\":[\"platform.claude.com\"]}],
               \"actions\":{\"tokenTransformation\":~A}}]}}" json))
            "gr8" nil nil)))
    (is (with-transformation "{\"type\":\"OAuthRefresh\",\"credentialRef\":{\"secret\":{\"name\":\"s\"}},
                                \"oauthRefresh\":{\"accessTokenKey\":\"at\",\"refreshTokenKey\":\"rt\"}}"))
    (dolist (bad '("{\"type\":\"OAuthRefresh\",\"credentialRef\":{\"secret\":{\"name\":\"s\"}},\"apiKey\":{}}"
                   "{\"type\":\"OAuthRefresh\",\"credentialRef\":{\"secret\":{\"name\":\"s\"}},\"oauthRefresh\":{\"accessTokenKey\":\"a b\"}}"
                   "{\"type\":\"OAuthRefresh\",\"credentialRef\":{\"secret\":{\"name\":\"s\"}},\"oauthRefresh\":{\"other\":\"x\"}}"
                   "{\"type\":\"OAuthRefresh\"}"))
      (signals gr8s.resources::kubernetes-error (with-transformation bad)))))

(test client-certificates-and-ssh-keys-are-admitted
  ;; podster-wv1w.31, .32, .36: the rules gr8 writes are admitted, and what the proxy
  ;; couldn't do as written is refused rather than dropped.
  (flet ((with-rule (match transformation)
           (gr8s.resources::normalize-core-resource
            "securityprofiles"
            (com.inuoe.jzon:parse
             (format nil "{\"apiVersion\":\"agents.kruise.io/v1alpha1\",\"kind\":\"SecurityProfile\",\"metadata\":{\"name\":\"p\",\"namespace\":\"gr8\"},
               \"spec\":{\"selector\":{},\"rules\":[{\"name\":\"r\",\"match\":[~A],
               \"actions\":{\"tokenTransformation\":~A}}]}}" match transformation))
            "gr8" nil nil)))
    (let ((host "{\"domains\":[\"git.example.com\"]}")
          (https "{\"domains\":[\"git.example.com\"],\"schemes\":[\"https\"]}")
          (secret "\"failStrategy\":\"Block\",\"credentialRef\":{\"secret\":{\"name\":\"s\"}}"))
      (is (with-rule https (format nil "{\"type\":\"ClientCertificate\",~A}" secret)))
      (is (with-rule host (format nil "{\"type\":\"SSHKey\",~A,\"sshKey\":{}}" secret)))
      (is (with-rule host (format nil "{\"type\":\"SSHKey\",~A,\"sshKey\":{\"user\":\"git\",\"ports\":[22,443]}}" secret)))
      (is (with-rule host (format nil "{\"type\":\"SSHKey\",~A}" secret)))
      (dolist (bad (list (list https (format nil "{\"type\":\"ClientCertificate\",~A,\"apiKey\":{}}" secret))
                         (list https (format nil "{\"type\":\"ClientCertificate\",~A,\"sshKey\":{}}" secret))
                         (list "{\"domains\":[\"git.example.com\"],\"schemes\":[\"http\"]}"
                               (format nil "{\"type\":\"ClientCertificate\",~A}" secret))
                         (list "{\"domains\":[\"git.example.com\"],\"methods\":[\"GET\"]}"
                               (format nil "{\"type\":\"ClientCertificate\",~A}" secret))
                         (list "{\"domains\":[\"git.example.com\"],\"paths\":[{\"value\":\"/a\"}]}"
                               (format nil "{\"type\":\"SSHKey\",~A}" secret))
                         (list https (format nil "{\"type\":\"SSHKey\",~A}" secret))
                         (list host (format nil "{\"type\":\"SSHKey\",~A,\"sshKey\":{\"user\":\"a b\"}}" secret))
                         (list host (format nil "{\"type\":\"SSHKey\",~A,\"sshKey\":{\"ports\":[0]}}" secret))
                         (list host (format nil "{\"type\":\"SSHKey\",~A,\"sshKey\":{\"ports\":[]}}" secret))
                         (list host (format nil "{\"type\":\"SSHKey\",~A,\"sshKey\":{\"ports\":[\"22\"]}}" secret))
                         (list host (format nil "{\"type\":\"SSHKey\",~A,\"sshKey\":{\"other\":1}}" secret))
                         (list host (format nil "{\"type\":\"SSHKey\",~A,\"apiKey\":{}}" secret))))
        (signals gr8s.resources::kubernetes-error (apply #'with-rule bad))))))

(test ci-the-proxy-swaps-the-refresh-tokens-in-and-out
  (flet ((octets (string) (trivial-utf-8:string-to-utf-8-bytes string))
         (text (octets) (trivial-utf-8:utf-8-bytes-to-string octets)))
    ;; JSON: the stand-in becomes the real token; anything else is left alone.
    (let ((swapped (gr8s.controllers::egress-refresh-request-body
                    (octets "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"gr8s-injected\",\"client_id\":\"c\"}")
                    "application/json" "sk-ant-ort-real")))
      (is (equal "sk-ant-ort-real" (gethash "refresh_token" (com.inuoe.jzon:parse (text swapped)))))
      (is (equal "c" (gethash "client_id" (com.inuoe.jzon:parse (text swapped))))))
    (is (null (gr8s.controllers::egress-refresh-request-body
               (octets "{\"grant_type\":\"authorization_code\",\"code\":\"x\"}") "application/json" "real")))
    (is (null (gr8s.controllers::egress-refresh-request-body
               (octets "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"someone-elses\"}") "application/json" "real")))
    ;; A form.
    (is (search "refresh_token=sk-ant-ort-real"
                (text (gr8s.controllers::egress-refresh-request-body
                       (octets "grant_type=refresh_token&refresh_token=gr8s-injected&client_id=c")
                       "application/x-www-form-urlencoded" "sk-ant-ort-real"))))
    ;; The response: stand-ins out, real tokens kept with their expiry.
    (multiple-value-bind (body tokens)
        (gr8s.controllers::egress-refresh-response-body
         (octets "{\"access_token\":\"sk-ant-oat-new\",\"refresh_token\":\"sk-ant-ort-new\",\"expires_in\":28800,\"token_type\":\"Bearer\"}")
         "accessToken" "refreshToken" :now-ms 1000)
      (let ((object (com.inuoe.jzon:parse (text body))))
        (is (equal "gr8s-injected" (gethash "access_token" object)))
        (is (equal "gr8s-injected" (gethash "refresh_token" object)))
        (is (equal "Bearer" (gethash "token_type" object))))
      (is (equal '(("accessToken" . "sk-ant-oat-new") ("refreshToken" . "sk-ant-ort-new") ("expiresAt" . "28801000"))
                 tokens)))
    (is (null (gr8s.controllers::egress-refresh-response-body (octets "{\"error\":\"invalid_grant\"}") "a" "r")))))

(test ci-the-server-writes-a-rotation-only-for-its-own-pod-and-rule
  (with-temporary-store (store path)
    (values path)
    (gr8s.resources::create-core-resource store "namespaces"
                                          (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "gr8")) nil)
    (gr8s.resources::create-core-resource
     store "secrets" (com.inuoe.jzon:parse "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"name\":\"login-claude\",\"namespace\":\"gr8\"},
                                             \"data\":{\"accessToken\":\"b2xk\",\"refreshToken\":\"b2xk\"}}")
     "gr8")
    (gr8s.resources::create-core-resource store "securityprofiles" (ci-refresh-profile) "gr8")
    (let ((pod (create-pod store (parse-pod "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",
                 \"metadata\":{\"name\":\"gr8-claude-x\",\"namespace\":\"gr8\",\"labels\":{\"gr8s.io/gr8-command\":\"claude\"}},
                 \"spec\":{\"nodeName\":\"worker-a\",\"containers\":[{\"name\":\"c\",\"image\":\"busybox\"}]}}"))))
      (flet ((rotation (&key (node "worker-a") (uid (pod-uid pod)) (secret "login-claude")
                           (values '(("accessToken" . "new-access") ("refreshToken" . "new-refresh") ("expiresAt" . "9"))))
               ;; Through the wire, as a node sends it: the map's encoding is the test.
               (gr8s.apiserver::apply-credential-rotation
                store node (ag-proto:deserialize-from-bytes
                            'gr8s.node.v1::credential-rotation
                            (ag-proto:serialize-to-bytes
                             (make-instance 'gr8s.node.v1::credential-rotation
                                            :namespace "gr8" :secret-name secret :pod-name "gr8-claude-x"
                                            :pod-uid uid :tokens values)))))
             (stored (key)
               (gr8s.network::secret-credential (gr8s.resources::get-core-resource store "secrets" "gr8" "login-claude") key)))
        (signals error (rotation :node "worker-b"))
        (signals error (rotation :uid "another"))
        (signals error (rotation :secret "anthropic"))
        (signals error (rotation :values '(("apiKey" . "x"))))
        (is (equal "old" (stored "accessToken")))
        (rotation)
        (is (equal "new-access" (stored "accessToken")))
        (is (equal "new-refresh" (stored "refreshToken")))
        (is (equal "9" (stored "expiresAt")))
        (is-true (gethash "gr8s.io/credential-rotated-at"
                          (gethash "annotations" (gethash "metadata" (gr8s.resources::get-core-resource
                                                                      store "secrets" "gr8" "login-claude")))))))))

(test ci-the-node-uses-refreshed-tokens-until-the-secret-holds-them
  ;; podster-g67m: the provider retires a refresh token once used, so the node may not
  ;; go back to the Secret's old one just because the Secret changed for some other reason.
  (let ((directory (uiop:ensure-directory-pathname
                    (sb-posix:mkdtemp (namestring (merge-pathnames "gr8s-test-XXXXXX" (uiop:temporary-directory)))))))
    (unwind-protect
         (let* ((runtime (gr8s.agent::make-node-runtime directory (gr8s.runtime::make-fake-runtime) nil))
                (secret (com.inuoe.jzon:parse "{\"metadata\":{\"name\":\"login-claude\",\"namespace\":\"gr8\",\"resourceVersion\":\"5\"},
                                                \"data\":{\"accessToken\":\"b2xk\"}}"))
                (sent '()))
           (flet ((holds (value)
                    (setf (gethash "accessToken" (gethash "data" secret))
                          (ag-grpc:base64-encode (trivial-utf-8:string-to-utf-8-bytes value))))
                  (used () (gr8s.agent::node-runtime-credential runtime secret "accessToken")))
             (let ((node (gr8s.agent::node-runtime-node-name runtime)))
               (setf (gethash node gr8s.agent::*credential-rotation-senders*) (lambda (rotation) (push rotation sent)))
               (unwind-protect
                    (gr8s.agent::note-refreshed-credentials runtime "gr8" "gone" secret '(("accessToken" . "new")))
                 (remhash node gr8s.agent::*credential-rotation-senders*)))
             (is (equal "new" (used)))
             ;; The Pod isn't in this node's store, so nothing could be sent for it.
             (is (null sent))
             ;; Changed, but still the spent token: the node keeps its own.
             (setf (gethash "resourceVersion" (gethash "metadata" secret)) "6")
             (is (equal "new" (used)))
             ;; A second refresh before the first was saved; then the Secret gets the
             ;; first's, also spent by now.
             (gr8s.agent::note-refreshed-credentials runtime "gr8" "gone" secret '(("accessToken" . "newer")))
             (holds "new")
             (is (equal "newer" (used)))
             (holds "newer")
             (is (equal "newer" (used)))
             ;; Another node's later refresh: the Secret's now.
             (holds "elsewhere")
             (is (equal "elsewhere" (used)))))
      (uiop:delete-directory-tree directory :validate t :if-does-not-exist :ignore))))

(test ci-the-node-sends-a-refresh-again-until-its-secret-holds-it
  (let ((directory (uiop:ensure-directory-pathname
                    (sb-posix:mkdtemp (namestring (merge-pathnames "gr8s-test-XXXXXX" (uiop:temporary-directory)))))))
    (unwind-protect
         (let* ((runtime (gr8s.agent::make-node-runtime directory (gr8s.runtime::make-fake-runtime) nil))
                (store (gr8s.agent::node-runtime-store runtime))
                (node (setf (gr8s.agent::node-runtime-node-name runtime) "worker-a"))
                (sent '())
                (*error-output* (make-broadcast-stream)))
           (gr8s.resources::create-core-resource store "namespaces"
                                                 (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "gr8")) nil)
           (gr8s.resources::create-core-resource
            store "secrets" (com.inuoe.jzon:parse "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"name\":\"login-claude\",\"namespace\":\"gr8\"},
                                                    \"data\":{\"accessToken\":\"b2xk\",\"refreshToken\":\"b2xk\"}}")
            "gr8")
           (gr8s.agent::put-assigned-pod
            store (parse-pod (format nil "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",
                 \"metadata\":{\"name\":\"gr8-claude-x\",\"namespace\":\"gr8\",\"uid\":\"u1\"},
                 \"spec\":{\"nodeName\":\"~A\",\"containers\":[{\"name\":\"c\",\"image\":\"busybox\"}]}}" node)))
           (labels ((secret () (gr8s.resources::get-core-resource store "secrets" "gr8" "login-claude"))
                    (pending () (hash-table-count (gr8s.agent::node-runtime-credential-rotations runtime)))
                    (save (access refresh)
                      (gr8s.resources::update-core-resource
                       store "secrets" "gr8" "login-claude"
                       (lambda (object)
                         (setf (gethash "data" object)
                               (gr8s.resources::core-object
                                "accessToken" (ag-grpc:base64-encode (trivial-utf-8:string-to-utf-8-bytes access))
                                "refreshToken" (ag-grpc:base64-encode (trivial-utf-8:string-to-utf-8-bytes refresh))))
                         object)))
                    (send (now) (gr8s.agent::send-credential-rotations runtime :now now)))
             (setf (gethash node gr8s.agent::*credential-rotation-senders*) (lambda (rotation) (push rotation sent)))
             (unwind-protect
                  (progn
                    (gr8s.agent::note-refreshed-credentials runtime "gr8" "gr8-claude-x" (secret)
                                                            '(("accessToken" . "a2") ("refreshToken" . "r2")))
                    (is (= 1 (length sent)))
                    (is (equal "u1" (slot-value (first sent) 'gr8s.node.v1::pod-uid)))
                    ;; Lost on the way: sent again, though not on every tick.
                    (let ((now (get-universal-time)))
                      (send (+ now 1))
                      (is (= 1 (length sent)))
                      (send (+ now 10))
                      (is (= 2 (length sent))))
                    (is (= 1 (pending)))
                    ;; With no session, it waits for one.
                    (remhash node gr8s.agent::*credential-rotation-senders*)
                    (send (+ (get-universal-time) 60))
                    (is (= 2 (length sent)))
                    (setf (gethash node gr8s.agent::*credential-rotation-senders*) (lambda (rotation) (push rotation sent)))
                    (send (+ (get-universal-time) 120))
                    (is (= 3 (length sent)))
                    ;; Saved: settled, never sent again.
                    (save "a2" "r2")
                    (send (+ (get-universal-time) 180))
                    (is (= 0 (pending)))
                    (is (= 3 (length sent)))
                    ;; Another node's refresh got there first: this one's are dropped.
                    (gr8s.agent::note-refreshed-credentials runtime "gr8" "gr8-claude-x" (secret)
                                                            '(("accessToken" . "a3") ("refreshToken" . "r3")))
                    (save "a4" "r4")
                    (send (+ (get-universal-time) 240))
                    (is (= 0 (pending)))
                    (is (equal "a4" (gr8s.agent::node-runtime-credential runtime (secret) "accessToken"))))
               (remhash node gr8s.agent::*credential-rotation-senders*))))
      (uiop:delete-directory-tree directory :validate t :if-does-not-exist :ignore))))

(test ci-the-proxy-says-how-a-refresh-went-without-its-tokens
  (flet ((logged (status body tokens)
           (with-output-to-string (*error-output*)
             (gr8s.controllers::egress-log-refresh
              status (trivial-utf-8:string-to-utf-8-bytes body) tokens))))
    (let ((ok (logged 200 "{\"access_token\":\"sk-ant-oat-secret\"}" '(("accessToken" . "sk-ant-oat-secret")))))
      (is (search "answered 200 with new tokens" ok))
      (is (null (search "secret" ok))))
    (is (search "answered 400 (invalid_grant)" (logged 400 "{\"error\":\"invalid_grant\"}" nil)))
    (is (search "(bad_code)" (logged 400 "{\"error\":\"bad\\n_code\"}" nil)))
    (is (search "answered 502" (logged 502 "<html>" nil)))))

;;; podster-wv1w.14: what a gr8 policy creates for one run.

;; Emitted by gr8's TestEmitLoginProfiles (internal/client/runpolicy.go in github.com/atgreen/gr8).
(defparameter +ci-run-security-profile+ "{\"apiVersion\":\"agents.kruise.io/v1alpha1\",\"kind\":\"SecurityProfile\",\"metadata\":{\"labels\":{\"app.kubernetes.io/managed-by\":\"gr8\"},\"name\":\"gr8-claude-abcde\",\"namespace\":\"gr8\"},\"spec\":{\"rules\":[{\"actions\":{\"tokenTransformation\":{\"apiKey\":{\"targetHeaders\":{\"names\":[\"authorization\"]},\"value\":{\"template\":\"Bearer {{ .Token }}\"}},\"credentialRef\":{\"secret\":{\"key\":\"token\",\"name\":\"gr8-claude-abcde-credential-0\"}},\"failStrategy\":\"Block\",\"type\":\"ApiKey\"}},\"match\":[{\"domains\":[\"api.github.com\"],\"methods\":[\"GET\",\"POST\"],\"paths\":[{\"type\":\"Prefix\",\"value\":\"/repos/atgreen/\"},{\"type\":\"Exact\",\"value\":\"/user\"}],\"schemes\":[\"https\"]}],\"name\":\"credential-0\"}],\"selector\":{\"matchLabels\":{\"gr8s.io/gr8-run\":\"gr8-claude-abcde\"}}}}")
(defparameter +ci-run-sandbox-profile+ "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"SandboxProfile\",\"metadata\":{\"labels\":{\"app.kubernetes.io/managed-by\":\"gr8\",\"gr8s.io/gr8-run\":\"gr8-claude-abcde\"},\"name\":\"gr8-claude-abcde\"},\"spec\":{\"commands\":[\"claude\"],\"egress\":{\"binaries\":[{\"hosts\":[\"api.github.com\"],\"paths\":[\"/usr/bin/gh\"]}],\"enforcement\":\"Audit\"},\"run\":\"gr8-claude-abcde\"}}")

(test ci-a-policys-run-profiles-are-valid-and-its-own-run-comes-first
  (is (gr8s.resources::normalize-core-resource "securityprofiles" (com.inuoe.jzon:parse +ci-run-security-profile+) "gr8" nil nil))
  ;; A credential bound to paths and methods (podster-wv1w.29) goes nowhere else.
  (let ((rules (gr8s.network::security-profile-spec-rules
                (first (gr8s.network::security-profile-specs-from-objects
                        (list (com.inuoe.jzon:parse +ci-run-security-profile+)))))))
    (flet ((matches (method path)
             (and (gr8s.network::matching-injection-rule rules "api.github.com" "https" method path) t)))
      (is-true (matches "GET" "/repos/atgreen/gr8s/pulls?state=open"))
      (is-true (matches "POST" "/user"))
      (is-false (matches "GET" "/user/repos"))
      (is-false (matches "GET" "/repos/someone-else/x"))
      (is-false (matches "DELETE" "/repos/atgreen/gr8s"))))
  (let ((run-profile (gr8s.resources::normalize-core-resource "sandboxprofiles" (com.inuoe.jzon:parse +ci-run-sandbox-profile+)
                                                              nil "gr8-claude-abcde" nil)))
    (flet ((enforcement (run)
             (gr8s.network::gr8-sandbox-enforcement
              (gr8s.network::make-np-pod :name run :namespace "gr8"
                                         :labels (gr8s.network::np-labels "gr8s.io/gr8-command" "claude" "gr8s.io/gr8-run" run))
              (list run-profile (ci-sandbox-profile "claude" '("claude") "{\"enforcement\":\"Enforce\"}")))))
      ;; Its own run gets the policy's Audit; any other run of claude, the standing profile.
      (is (eq :audit (enforcement "gr8-claude-abcde")))
      (is (eq :enforce (enforcement "gr8-claude-zzzzz")))))
  (let ((bad (ci-sandbox-profile "x" '("x"))))
    (setf (gethash "run" (gethash "spec" bad)) "Not A Pod!")
    (signals gr8s.resources::kubernetes-error
      (gr8s.resources::normalize-core-resource "sandboxprofiles" bad nil "x" nil))))

(test ci-the-agents-injector-finds-the-credential-in-its-store
  ;; podster-sxfe: the injector called an undefined GR8S.AGENT::GET-CORE-RESOURCE,
  ;; which IGNORE-ERRORS turned into "credential unavailable" on every node. The
  ;; proxy's tests hand it a matcher, so only the agent's own injector shows this.
  (let ((directory (uiop:ensure-directory-pathname
                    (sb-posix:mkdtemp (namestring (merge-pathnames "gr8s-test-XXXXXX" (uiop:temporary-directory)))))))
    (unwind-protect
         (let* ((runtime (gr8s.agent::make-node-runtime directory (gr8s.runtime::make-fake-runtime) nil))
                (store (gr8s.agent::node-runtime-store runtime))
                (ip-map (make-hash-table :test #'equal)))
           (gr8s.resources::create-core-resource store "namespaces"
                                                 (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "gr8")) nil)
           (gr8s.resources::create-core-resource
            store "secrets" (com.inuoe.jzon:parse "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"name\":\"anthropic\",\"namespace\":\"gr8\"},
                                                    \"data\":{\"apiKey\":\"c2stYW50LXJlYWw=\"}}")
            "gr8")
           (setf (gethash "10.80.32.7" ip-map)
                 (gr8s.network::make-np-pod :name "gr8-claude-x" :namespace "gr8"
                                            :labels (gr8s.network::np-labels "gr8s.io/gr8-command" "claude"))
                 (gr8s.agent::node-runtime-egress-view runtime)
                 (list ip-map nil nil (gr8s.network::security-profile-specs-from-objects
                                       (list (com.inuoe.jzon:parse +ci-profile-json+)))))
           (let ((matcher (gr8s.agent::node-runtime-egress-injector runtime "10.80.32.7" "api.anthropic.com" "https")))
             (is (functionp matcher))
             (multiple-value-bind (rule headers value) (funcall matcher "POST" "/v1/messages")
               (is (equal "claude-anthropic/anthropic-api-key" rule))
               (is (equal '("x-api-key") headers))
               (is (equal "sk-ant-real" value))))
           ;; A Secret recording its stand-in is swapped in by value instead
           ;; (podster-wv1w.27); one too short to be gr8's is not taken for one.
           (flet ((annotate (stand-in)
                    (gr8s.resources::update-core-resource
                     store "secrets" "gr8" "anthropic"
                     (lambda (secret)
                       (setf (gethash "annotations" (gethash "metadata" secret))
                             (gr8s.resources::core-object "gr8s.io/stand-in" stand-in))
                       secret))))
             (annotate "gr8s-injected-0123456789abcdef")
             (multiple-value-bind (rule headers value refresh swaps)
                 (funcall (gr8s.agent::node-runtime-egress-injector runtime "10.80.32.7" "api.anthropic.com" "https")
                          "POST" "/v1/messages")
               (is (equal '(nil nil nil nil) (list rule headers value refresh)))
               (is (equal '(("gr8s-injected-0123456789abcdef" "sk-ant-real" "claude-anthropic/anthropic-api-key"))
                          swaps)))
             (annotate "gr8s-injected-short")
             (is (equal "claude-anthropic/anthropic-api-key"
                        (funcall (gr8s.agent::node-runtime-egress-injector runtime "10.80.32.7" "api.anthropic.com" "https")
                                 "POST" "/v1/messages")))
             ;; gr8's newer stand-ins (podster-wv1w.30), and their expiry: one past it is
             ;; swapped for nothing, so the proxy refuses it.
             (flet ((swaps (&rest annotations)
                      (gr8s.resources::update-core-resource
                       store "secrets" "gr8" "anthropic"
                       (lambda (secret)
                         (setf (gethash "annotations" (gethash "metadata" secret))
                               (apply #'gr8s.resources::core-object annotations))
                         secret))
                      (nth-value 4 (funcall (gr8s.agent::node-runtime-egress-injector
                                             runtime "10.80.32.7" "api.anthropic.com" "https")
                                            "POST" "/v1/messages"))))
               (let ((stand-in "gr8_0123456789abcdef0123456789abcdef"))
                 (is (equal `((,stand-in "sk-ant-real" "claude-anthropic/anthropic-api-key"))
                            (swaps "gr8s.io/stand-in" stand-in)))
                 (is (equal `((,stand-in "sk-ant-real" "claude-anthropic/anthropic-api-key"))
                            (swaps "gr8s.io/stand-in" stand-in "gr8s.io/stand-in-expires" "2999-01-01T00:00:00Z")))
                 (is (equal `((,stand-in nil "claude-anthropic/anthropic-api-key"))
                            (swaps "gr8s.io/stand-in" stand-in "gr8s.io/stand-in-expires" "2001-01-01T00:00:00Z"))))))
           ;; Another Pod's address gets nothing.
           (is (null (gr8s.agent::node-runtime-egress-injector runtime "10.80.32.9" "api.anthropic.com" "https"))))
      (uiop:delete-directory-tree directory :validate t :if-does-not-exist :ignore))))

(test stand-ins-of-both-forms-are-known-and-expire
  (flet ((secret (&rest annotations)
           (gr8s.resources::core-object
            "metadata" (gr8s.resources::core-object "annotations" (apply #'gr8s.resources::core-object annotations)))))
    ;; gr8_ and 32 hex digits (podster-wv1w.30), after any shaping prefix; the older form;
    ;; a login's bare placeholder. A real KeyFence token is none of them.
    (is (gr8s.network::stand-in-p "Bearer gho_gr8_0123456789abcdef0123456789abcdef"))
    (is (gr8s.network::stand-in-p "gr8s-injected-0123456789abcdef"))
    (is (gr8s.network::stand-in-p "gr8s-injected"))
    (is (not (gr8s.network::stand-in-p "Bearer kf_0123456789abcdef0123456789abcdef")))
    (is (not (gr8s.network::stand-in-p "gr8_0123456789abcdef")))
    (is (equal "gr8_0123456789abcdef0123456789abcdef"
               (gr8s.network::secret-stand-in (secret "gr8s.io/stand-in" "gr8_0123456789abcdef0123456789abcdef"))))
    (is (null (gr8s.network::secret-stand-in (secret "gr8s.io/stand-in" "gr8_0123"))))
    ;; No expiry lasts as long as the Secret; an unreadable one fails closed.
    (let ((now (encode-universal-time 0 0 12 30 11 2026 0)))
      (is (not (gr8s.network::secret-stand-in-expired-p (secret) now)))
      (is (not (gr8s.network::secret-stand-in-expired-p (secret "gr8s.io/stand-in-expires" "2026-11-30T12:00:01Z") now)))
      (is (gr8s.network::secret-stand-in-expired-p (secret "gr8s.io/stand-in-expires" "2026-11-30T12:00:00Z") now))
      (is (gr8s.network::secret-stand-in-expired-p (secret "gr8s.io/stand-in-expires" "2026-11-30T13:00:00+01:00") now))
      (is (gr8s.network::secret-stand-in-expired-p (secret "gr8s.io/stand-in-expires" "tomorrow") now)))))

(test a-client-certificate-rule-matches-by-host-alone
  ;; podster-wv1w.32: presented on the handshake, so a match narrowed to paths or
  ;; methods is dropped rather than widened to the whole host.
  (let* ((profile (com.inuoe.jzon:parse "{\"metadata\":{\"name\":\"p\",\"namespace\":\"gr8\"},
  \"spec\":{\"selector\":{},\"rules\":[{\"name\":\"cert\",
   \"match\":[{\"domains\":[\"mtls.example\"]},{\"domains\":[\"narrow.example\"],\"paths\":[{\"value\":\"/a\"}]}],
   \"actions\":{\"tokenTransformation\":{\"type\":\"ClientCertificate\",
     \"credentialRef\":{\"secret\":{\"name\":\"client\"}}}}}]}}"))
         (rules (gr8s.network::security-profile-spec-rules
                 (first (gr8s.network::security-profile-specs-from-objects (list profile))))))
    (is (= 1 (length rules)))
    (is (eq :client-certificate (gr8s.network::injection-rule-kind (first rules))))
    (is (eq (first rules) (gr8s.network::client-certificate-rule rules "mtls.example")))
    (is (null (gr8s.network::client-certificate-rule rules "narrow.example")))
    (is (null (gr8s.network::client-certificate-rule rules "other.example")))))

(test an-ssh-key-rule-is-for-the-hosts-ssh-alone
  ;; podster-wv1w.31: matched by host, for the bastion, and not a reason to terminate
  ;; the host's TLS.
  (let* ((profile (com.inuoe.jzon:parse "{\"metadata\":{\"name\":\"p\",\"namespace\":\"gr8\"},
  \"spec\":{\"selector\":{},\"rules\":[{\"name\":\"ssh\",
   \"match\":[{\"domains\":[\"github.com\"]},{\"domains\":[\"narrow.example\"],\"methods\":[\"GET\"]}],
   \"actions\":{\"tokenTransformation\":{\"type\":\"SSHKey\",\"sshKey\":{\"user\":\"git\"},
     \"credentialRef\":{\"secret\":{\"name\":\"key\"}}}}}]}}"))
         (rules (gr8s.network::security-profile-spec-rules
                 (first (gr8s.network::security-profile-specs-from-objects (list profile))))))
    (is (= 1 (length rules)))
    (is (eq :ssh-key (gr8s.network::injection-rule-kind (first rules))))
    (is (equal "git" (gr8s.network::injection-rule-user (first rules))))
    (is (eq (first rules) (gr8s.network::ssh-key-rule rules "github.com" 22)))
    (is (null (gr8s.network::ssh-key-rule rules "narrow.example" 22)))
    ;; Without ports, the rule is for port 22 alone.
    (is (null (gr8s.network::ssh-key-rule rules "github.com" 2222)))
    (is (not (gr8s.network::injection-host-p rules "github.com")))))

(test an-ssh-key-rule-may-name-its-ports
  ;; podster-wv1w.36: GitHub's SSH also answers on ssh.github.com:443. A port that
  ;; isn't one is ignored, and a rule left with none matches no port.
  (flet ((rules (ports)
           (gr8s.network::security-profile-spec-rules
            (first (gr8s.network::security-profile-specs-from-objects
                    (list (com.inuoe.jzon:parse
                           (format nil "{\"metadata\":{\"name\":\"p\",\"namespace\":\"gr8\"},
  \"spec\":{\"selector\":{},\"rules\":[{\"name\":\"ssh\",\"match\":[{\"domains\":[\"ssh.github.com\"]}],
   \"actions\":{\"tokenTransformation\":{\"type\":\"SSHKey\",\"sshKey\":{\"ports\":~A},
     \"credentialRef\":{\"secret\":{\"name\":\"key\"}}}}}]}}" ports))))))))
    (let ((rules (rules "[443, 2222, \"22\", 0, 65536, 1.5]")))
      (is (equal '(443 2222) (gr8s.network::injection-rule-ports (first rules))))
      (is (eq (first rules) (gr8s.network::ssh-key-rule rules "ssh.github.com" 443)))
      (is (eq (first rules) (gr8s.network::ssh-key-rule rules "ssh.github.com" 2222)))
      (is (null (gr8s.network::ssh-key-rule rules "ssh.github.com" 22)))
      (is (null (gr8s.network::ssh-key-rule rules "other.example" 443))))
    (let ((rules (rules "[\"x\"]")))
      (is (null (gr8s.network::ssh-key-rule rules "ssh.github.com" 22))))))

;;; A signing key (podster-0ii.4): for no host, so no match; the node's agent signs the
;;; Pod's SSHSIG blobs in its namespaces with the Secret's ssh-privatekey.

(defun ci-signing-profile (rule)
  (format nil "{\"apiVersion\":\"agents.kruise.io/v1alpha1\",\"kind\":\"SecurityProfile\",
    \"metadata\":{\"name\":\"p\",\"namespace\":\"gr8\"},
    \"spec\":{\"selector\":{\"matchLabels\":{\"gr8s.io/gr8-run\":\"gr8-claude-x\"}},\"rules\":[~A]}}" rule))

(defun ci-signing-rule (transformation &optional (match ""))
  (format nil "{\"name\":\"signing\",~A\"actions\":{\"tokenTransformation\":~A}}" match transformation))

(test signing-keys-are-admitted-for-no-host
  (let ((secret "\"failStrategy\":\"Block\",\"credentialRef\":{\"secret\":{\"name\":\"s\"}}"))
    (flet ((admit (transformation &optional (match ""))
             (ci-normalize (ci-signing-profile (ci-signing-rule transformation match)))))
      (is (admit (format nil "{\"type\":\"SigningKey\",~A}" secret)))
      (is (admit (format nil "{\"type\":\"SigningKey\",~A,\"signingKey\":{}}" secret)))
      (is (admit (format nil "{\"type\":\"SigningKey\",~A,\"signingKey\":{\"namespaces\":[\"git\",\"me@example.com\"]}}"
                         secret)))
      (dolist (bad (list
                    ;; A signing key is for no host.
                    (list (format nil "{\"type\":\"SigningKey\",~A}" secret)
                          "\"match\":[{\"domains\":[\"github.com\"]}],")
                    (list (format nil "{\"type\":\"SigningKey\",~A,\"signingKey\":{\"namespaces\":[]}}" secret))
                    (list (format nil "{\"type\":\"SigningKey\",~A,\"signingKey\":{\"namespaces\":[\"a b\"]}}" secret))
                    (list (format nil "{\"type\":\"SigningKey\",~A,\"signingKey\":{\"other\":1}}" secret))
                    (list (format nil "{\"type\":\"SigningKey\",~A,\"apiKey\":{}}" secret))
                    (list (format nil "{\"type\":\"SigningKey\",~A,\"sshKey\":{}}" secret))
                    (list (format nil "{\"type\":\"SSHKey\",~A,\"signingKey\":{}}" secret)
                          "\"match\":[{\"domains\":[\"github.com\"]}],")
                    ;; Every other type still needs a match.
                    (list (format nil "{\"type\":\"SSHKey\",~A}" secret))))
        (signals gr8s.resources::kubernetes-error (apply #'admit bad))))))

(test a-signing-key-rule-is-for-no-host
  (let ((rules (gr8s.network::security-profile-spec-rules
                (first (gr8s.network::security-profile-specs-from-objects
                        (list (com.inuoe.jzon:parse
                               (ci-signing-profile
                                (ci-signing-rule "{\"type\":\"SigningKey\",\"credentialRef\":{\"secret\":{\"name\":\"key\"}}}")))))))))
    (is (= 1 (length rules)))
    (is (eq :signing-key (gr8s.network::injection-rule-kind (first rules))))
    (is (equal '("git") (gr8s.network::injection-rule-signature-namespaces (first rules))))
    (is (eq (first rules) (gr8s.network::signing-key-rule rules)))
    (is (null (gr8s.network::injection-rule-domains (first rules))))
    (is (not (gr8s.network::injection-host-p rules "github.com")))
    (is (null (gr8s.network::matching-injection-rules rules "github.com" "https" "GET" "/")))))

(test the-agents-signing-key-is-for-its-pods-processes-alone
  (let ((directory (uiop:ensure-directory-pathname
                    (sb-posix:mkdtemp (namestring (merge-pathnames "gr8s-test-XXXXXX" (uiop:temporary-directory)))))))
    (unwind-protect
         (let* ((runtime (gr8s.agent::make-node-runtime directory (gr8s.runtime::make-fake-runtime) nil))
                (store (gr8s.agent::node-runtime-store runtime))
                (ip-map (make-hash-table :test #'equal))
                (pids (lambda (runtime namespace name)
                        (declare (ignore runtime namespace))
                        (cond ((equal name "gr8-claude-x") '(100 101))
                              ((equal name "gr8-other") '(200))))))
           (gr8s.resources::create-core-resource store "namespaces"
                                                 (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "gr8")) nil)
           (setf (gethash "10.80.32.7" ip-map)
                 (gr8s.network::make-np-pod :name "gr8-claude-x" :namespace "gr8" :ip "10.80.32.7"
                                            :labels (gr8s.network::np-labels "gr8s.io/gr8-run" "gr8-claude-x"))
                 (gethash "10.80.32.9" ip-map)
                 (gr8s.network::make-np-pod :name "gr8-other" :namespace "gr8" :ip "10.80.32.9"
                                            :labels (gr8s.network::np-labels "gr8s.io/gr8-run" "gr8-other"))
                 (gr8s.agent::node-runtime-egress-view runtime)
                 (list ip-map nil nil (gr8s.network::security-profile-specs-from-objects
                                       (list (com.inuoe.jzon:parse
                                              (ci-signing-profile
                                               (ci-signing-rule "{\"type\":\"SigningKey\",\"credentialRef\":{\"secret\":{\"name\":\"key\"}},
                                                                  \"signingKey\":{\"namespaces\":[\"git\"]}}")))))))
           ;; Without its Secret, nothing is signed.
           (is (null (gr8s.agent::node-runtime-signing runtime 101 :pod-pids pids)))
           (gr8s.resources::create-core-resource
            store "secrets" (com.inuoe.jzon:parse "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"name\":\"key\",\"namespace\":\"gr8\"},
                                                    \"data\":{\"ssh-privatekey\":\"cmVhbC1rZXk=\"}}")
            "gr8")
           (multiple-value-bind (preamble peer rule) (gr8s.agent::node-runtime-signing runtime 101 :pod-pids pids)
             (is (equal "real-key" (gethash "privateKey" preamble)))
             (is (equalp #("git") (gethash "namespaces" preamble)))
             (is (equal "10.80.32.7" peer))
             (is (equal "p/signing" rule)))
           ;; Another Pod's process, which no SigningKey selects, and one in no Pod, get nothing.
           (is (null (gr8s.agent::node-runtime-signing runtime 200 :pod-pids pids)))
           (is (null (gr8s.agent::node-runtime-signing runtime 999 :pod-pids pids))))
      (uiop:delete-directory-tree directory :validate t :if-does-not-exist :ignore))))

;;; The node's agent socket hands a connection it can place to gr8s-ssh agent, after a
;;; preamble, and reports what the helper says it signed. Here the helper is cat, after
;;; reporting one signature on stderr; whom the connection is from is this process.

(test the-signing-agent-relays-to-the-helper-and-reports-signatures
  (let* ((directory (uiop:ensure-directory-pathname
                     (sb-posix:mkdtemp (namestring (merge-pathnames "gr8s-sign-XXXXXX" (uiop:temporary-directory))))))
         (program (namestring (merge-pathnames "gr8s-ssh" directory)))
         (path (namestring (merge-pathnames "agent.sock" directory)))
         (flows '())
         (lock (bt:make-lock))
         (asked '()))
    (with-open-file (out program :direction :output :if-exists :supersede)
      (format out "#!/bin/sh~%[ \"$1\" = agent ] || exit 9~%")
      (format out "echo '{\"namespace\":\"git\",\"key\":\"SHA256:k\",\"hashAlgorithm\":\"sha512\",\"messageHash\":\"ab\"}' >&2~%")
      (format out "exec cat~%"))
    (sb-posix:chmod program #o755)
    ;; Set, not bound: the agent serves each connection on a thread of its own.
    (setf gr8s.controllers::*egress-ssh-bastion* program)
    (let ((sink gr8s.controllers::*gateway-flow-sink*)
          (agent nil))
      (setf gr8s.controllers::*gateway-flow-sink*
            (lambda (flow) (bt:with-lock-held (lock) (push flow flows))))
      (unwind-protect
           (flet ((exchange ()
                    (let ((socket (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
                      (setf asked '())
                      (unwind-protect
                           (progn
                             (sb-bsd-sockets:socket-connect socket path)
                             (let ((stream (sb-bsd-sockets:socket-make-stream socket :input t :output t
                                                                                     :element-type 'character)))
                               (write-line "request" stream)
                               (force-output stream)
                               (list (handler-case (read-line stream nil nil) (error () nil))
                                     (handler-case (read-line stream nil nil) (error () nil)))))
                        (ignore-errors (sb-bsd-sockets:socket-close socket))))))
             (let ((placed t))
               (setf agent (gr8s.controllers::start-signing-agent
                            (lambda (pid)
                              (push pid asked)
                              (and placed
                                   (values (gr8s.resources::core-object "privateKey" "k" "namespaces" #("git"))
                                           "10.80.32.7" "p/signing")))
                            :path path))
               ;; Anyone may connect: whom they are is the kernel's word.
               (is (= #o666 (logand #o777 (sb-posix:stat-mode (sb-posix:stat path)))))
               (destructuring-bind (preamble echoed) (exchange)
                 (is (equal (list (sb-posix:getpid)) asked))
                 (is (equal "k" (gethash "privateKey" (com.inuoe.jzon:parse preamble))))
                 (is (equal "request" echoed)))
               ;; The report reaches the flows once the helper's stderr is read.
               (loop repeat 50 until (bt:with-lock-held (lock) flows) do (sleep 0.05))
               (let* ((flow (bt:with-lock-held (lock) (first flows)))
                      (l7 (and flow (gethash "l7" flow))))
                 (is (equal "10.80.32.7" (and flow (gethash "podAddress" flow))))
                 (is (equal "signature" (and l7 (gethash "type" l7))))
                 (is (equal "p/signing" (and l7 (gethash "injected" l7))))
                 (is (equal "git" (and l7 (gethash "namespace" l7))))
                 (is (equal "ab" (and l7 (gethash "messageHash" l7))))
                 (is (null (and l7 (nth-value 1 (gethash "privateKey" l7))))))
               ;; A process the node can't place gets nothing.
               (setf placed nil)
               (is (equal '(nil nil) (exchange)))))
        (when agent (gr8s.controllers::stop-signing-agent agent))
        (setf gr8s.controllers::*egress-ssh-bastion* nil
              gr8s.controllers::*gateway-flow-sink* sink)
        (is (not (probe-file path)))
        (uiop:delete-directory-tree directory :validate t :if-does-not-exist :ignore)))))
