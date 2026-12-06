;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Verify x-kubernetes-validations: compile and cost checks when a definition is
;;;; admitted, self and oldSelf at write time, runtime cost limits, ratcheting and
;;;; the CEL libraries rules use.

(in-package #:gr8s/tests)
(def-suite crd-validation-rules :in gr8s)
(in-suite crd-validation-rules)

(defun rule-schema (text)
  "Parse a JSON schema."
  (com.inuoe.jzon:parse text))

(test nested-unbounded-collections-share-the-request-cardinality-bound
  ;; AlertmanagerConfig receivers[].snsConfigs[].sigv4 uses this presence rule.
  ;; Nested unbounded collections share one request-size limit, not one each.
  (let* ((leaf (rule-schema "{\"type\":\"object\",\"properties\":{\"externalId\":{\"type\":\"string\"},\"roleArn\":{\"type\":\"string\"}},\"x-kubernetes-validations\":[{\"rule\":\"!has(self.externalId) || has(self.roleArn)\"}]}"))
         (schema (gr8s.resources::core-object
                  "type" "array" "items"
                  (gr8s.resources::core-object "type" "array" "items" leaf)))
         (total (list 0))
         (cost (nth-value 2 (gr8s.resources::crd-compile-rule-expression
                            "!has(self.externalId) || has(self.roleArn)" leaf nil nil))))
    (gr8s.resources::crd-check-schema-rules schema "openAPIV3Schema" nil 1 nil total)
    (is (= (car total) (* cost (floor gr8s.resources::+crd-maximum-request-bytes+
                                      (1+ (gr8s.resources::cel-schema-min-size leaf))))))))

(test rule-cardinality-retains-explicit-limits-until-an-unbounded-ancestor
  (let* ((leaf (rule-schema "{\"type\":\"integer\",\"x-kubernetes-validations\":[{\"rule\":\"self >= 0\"}]}"))
         (cost (nth-value 2 (gr8s.resources::crd-compile-rule-expression "self >= 0" leaf nil nil))))
    (dolist (collection '("array" "object"))
      (dolist (bounds '((2 3) (nil 3) (2 nil) (0 3)))
        (let ((schema leaf) (total (list 0)))
          (dolist (bound (reverse bounds))
            (setf schema (gr8s.resources::core-object
                          "type" collection
                          (if (equal collection "array") "items" "additionalProperties") schema))
            (when bound
              (setf (gethash (if (equal collection "array") "maxItems" "maxProperties") schema) bound)))
          (gr8s.resources::crd-check-schema-rules schema "openAPIV3Schema" nil 1 nil total)
          (is (= (car total)
                 (* cost (if (every #'identity bounds) (reduce #'* bounds)
                             (floor gr8s.resources::+crd-maximum-request-bytes+ 2))))))))))

(test nested-message-expression-cost-is-not-multiplied-by-cardinality
  (let* ((leaf (rule-schema "{\"type\":\"object\",\"properties\":{\"message\":{\"type\":\"string\",\"maxLength\":8},\"allowed\":{\"type\":\"boolean\"}},\"x-kubernetes-validations\":[{\"rule\":\"self.allowed\",\"messageExpression\":\"self.message\"}]}"))
         (schema (gr8s.resources::core-object "type" "array" "maxItems" 10 "items" leaf))
         (total (list 0)))
    (gr8s.resources::crd-check-schema-rules schema "openAPIV3Schema" nil 1 nil total)
    (is (= (car total)
           (+ (* 10 (nth-value 2 (gr8s.resources::crd-compile-rule-expression "self.allowed" leaf nil nil)))
              (nth-value 2 (gr8s.resources::crd-compile-rule-expression "self.message" leaf nil nil)))))))

(defun rule-definition (schema-text &key (plural "rulers"))
  "Build a definition whose single version uses the JSON schema SCHEMA-TEXT."
  (gr8s.resources::core-object
   "apiVersion" "apiextensions.k8s.io/v1" "kind" "CustomResourceDefinition"
   "metadata" (gr8s.resources::core-object "name" (format nil "~A.rules.example.test" plural))
   "spec" (gr8s.resources::core-object
           "group" "rules.example.test" "scope" "Namespaced"
           "names" (gr8s.resources::core-object "plural" plural "kind" "Ruler")
           "versions" (vector (gr8s.resources::core-object "name" "v1" "served" t "storage" t
                                                 "schema" (gr8s.resources::core-object "openAPIV3Schema" (rule-schema schema-text)))))))

(defparameter +rule-spec-schema+
  "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"object\",\"x-kubernetes-validations\":[
     {\"rule\":\"self.x + self.y > 0\"},
     {\"rule\":\"self.firstArray.isSorted() && self.secondArray.isSorted() && ((self.firstArray.sum() + self.secondArray.sum()) % 2 == 0)\"},
     {\"rule\":\"self.largeArray.all(x, self.largeArray.all(y, y == x))\"}],
     \"properties\":{\"x\":{\"type\":\"integer\"},\"y\":{\"type\":\"integer\"},
       \"firstArray\":{\"type\":\"array\",\"maxItems\":1000,\"items\":{\"type\":\"integer\"}},
       \"secondArray\":{\"type\":\"array\",\"maxItems\":1000,\"items\":{\"type\":\"integer\"}},
       \"largeArray\":{\"type\":\"array\",\"maxItems\":725,\"items\":{\"type\":\"integer\"}}}},
     \"status\":{\"type\":\"object\",\"x-kubernetes-validations\":[{\"rule\":\"self.health == 'ok' || self.health == 'unhealthy'\"}],
       \"properties\":{\"health\":{\"type\":\"string\"}}}}}")

(defun rule-object (name &rest fields)
  "Build a Ruler in namespace default with FIELDS at its top level."
  (let ((object (gr8s.resources::core-object "apiVersion" "rules.example.test/v1" "kind" "Ruler"
                                   "metadata" (gr8s.resources::core-object "name" name "namespace" "default"))))
    (loop for (key value) on fields by #'cddr do (setf (gethash key object) value))
    object))

(defparameter +rule-path+ "/apis/rules.example.test/v1/namespaces/default/rulers")
(defparameter +rule-crd-path+ "/apis/apiextensions.k8s.io/v1/customresourcedefinitions")

(defun rule-refused-message (expected schema-text)
  "Require the definition to be refused with EXPECTED in its message."
  (let ((status (check-core-status 422 +rule-crd-path+ :method :post :object (rule-definition schema-text))))
    (is (search expected (gethash "message" status)) "~A" (gethash "message" status))))

(defun rule-spec (&rest fields)
  "Build a spec object from FIELDS."
  (apply #'gr8s.resources::core-object fields))

(test comprehension-results-carry-their-source-size-bound
  ;; A map/filter/transform result holds at most as many entries as its source,
  ;; so a size-sensitive operation over it (here ==) is affordable when the
  ;; source is bounded. Regression: these results were typed as unbounded, which
  ;; inflated the estimate to ~9e17 and refused WorkerPool's immutability rule
  ;; self.map(c, c.name) == oldSelf.map(c, c.name) over a maxItems:1 array.
  (let* ((item (gr8s.resources::core-object "type" "object" "required" #("name")
                                  "properties" (gr8s.resources::core-object "name" (gr8s.resources::core-object "type" "string"))))
         (bounded (gr8s.resources::core-object "type" "array" "maxItems" 1 "items" item)))
    (flet ((cost (schema)
             (nth-value 2 (gr8s.resources::crd-compile-rule-expression
                           "self.map(c, c.name) == oldSelf.map(c, c.name)" schema nil nil))))
      (is (< (cost bounded) gr8s.resources::+crd-rule-cost-limit+)))))

(test object-immutability-rules-admit-and-enforce-updates
  ;; KubeVirt's backup CRDs put this transition rule on the entire spec.
  (with-core-api (store path)
    (values store path)
    (check-core-status 201 +rule-crd-path+ :method :post
      :object (rule-definition
               "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"}},\"x-kubernetes-validations\":[{\"rule\":\"self == oldSelf\",\"message\":\"spec is immutable\"}]}}}"))
    (let* ((created (check-core-status 201 +rule-path+ :method :post
                     :object (rule-object "immutable" "spec" (rule-spec "name" "original"))))
           (item (concatenate 'string +rule-path+ "/immutable")))
      (check-core-status 200 item :method :put :object created)
      (setf (gethash "name" (gethash "spec" created)) "changed")
      (let ((status (check-core-status 422 item :method :put :object created)))
        (is (search "spec is immutable" (gethash "message" status)))))))

(test rules-are-compiled-when-a-definition-is-admitted
  (with-core-api (store path)
    (values store path)
    (rule-refused-message
     "undefined field 'z'"
     "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"object\",\"x-kubernetes-validations\":[{\"rule\":\"self.z == 100\"}],\"properties\":{\"x\":{\"type\":\"integer\"}}}}}")
    (rule-refused-message
     "Syntax error"
     "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"object\",\"x-kubernetes-validations\":[{\"rule\":\"self = 42\"}]}}}")
    (rule-refused-message
     "exceeds budget"
     "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"array\",\"items\":{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"x-kubernetes-validations\":[{\"rule\":\"self.all(s, s == 'string constant')\"}]}}}}}}")
    (rule-refused-message
     "must evaluate to a bool"
     "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"object\",\"x-kubernetes-validations\":[{\"rule\":\"self.x\"}],\"properties\":{\"x\":{\"type\":\"integer\"}}}}}")
    (rule-refused-message
     "oldSelf cannot be used on the uncorrelatable"
     "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"array\",\"items\":{\"type\":\"integer\",\"x-kubernetes-validations\":[{\"rule\":\"self > oldSelf\"}]}}}}")
    (rule-refused-message
     "may not be set if oldSelf is not used"
     "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"object\",\"x-kubernetes-validations\":[{\"rule\":\"self.x > 0\",\"optionalOldSelf\":true}],\"properties\":{\"x\":{\"type\":\"integer\"}}}}}")
    (rule-refused-message
     "messageExpression must evaluate to a string"
     "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"object\",\"x-kubernetes-validations\":[{\"rule\":\"self.x > 0\",\"messageExpression\":\"self.x\"}],\"properties\":{\"x\":{\"type\":\"integer\"}}}}}")
    (rule-refused-message
     "Unsupported value"
     "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"object\",\"x-kubernetes-validations\":[{\"rule\":\"self.x > 0\",\"reason\":\"Nope\"}],\"properties\":{\"x\":{\"type\":\"integer\"}}}}}")
    (rule-refused-message
     "must be a valid path"
     "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"object\",\"x-kubernetes-validations\":[{\"rule\":\"self.x > 0\",\"fieldPath\":\".nope\"}],\"properties\":{\"x\":{\"type\":\"integer\"}}}}}")))

(test rules-run-with-their-costs-on-writes
  (with-core-api (store path)
    (values store path)
    (check-core-status 201 "/api/v1/namespaces" :method :post
      :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Namespace" "metadata" (gr8s.resources::core-object "name" "default")))
    (check-core-status 201 +rule-crd-path+ :method :post :object (rule-definition +rule-spec-schema+))
    (check-core-status 201 +rule-path+ :method :post
      :object (rule-object "ok" "spec" (rule-spec "x" 1 "y" 0 "firstArray" #(3 4) "secondArray" #(5 10) "largeArray" #(2 2))))
    (let ((status (check-core-status 422 +rule-path+ :method :post
                    :object (rule-object "bad" "spec" (rule-spec "x" 0 "y" 0 "firstArray" #(1) "secondArray" #(1) "largeArray" #())))))
      (is (search "failed rule" (gethash "message" status)) "~A" (gethash "message" status)))
    ;; An absent field is an error that names the rule, not a pass.
    (let ((status (check-core-status 422 +rule-path+ :method :post :object (rule-object "missing" "spec" (rule-spec "y" 1)))))
      (is (search "no such key" (gethash "message" status)) "~A" (gethash "message" status)))
    (let ((status (check-core-status 422 +rule-path+ :method :post
                    :object (rule-object "costly" "spec" (rule-spec "largeArray" (make-array 725 :initial-element 20))))))
      (is (search "call cost exceeds limit" (gethash "message" status)) "~A" (gethash "message" status)))))

(defun rule-simple-definition (rule-json &optional (property "{\"type\":\"integer\"}"))
  "Establish a definition whose spec.num carries RULE-JSON."
  (let ((schema (format nil "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"object\",\"properties\":{\"num\":~A}}}}"
                        (format nil "{~A,\"x-kubernetes-validations\":[~A]}"
                                (subseq property 1 (1- (length property))) rule-json))))
    (check-core-status 201 "/api/v1/namespaces" :method :post
      :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Namespace" "metadata" (gr8s.resources::core-object "name" "default")))
    (check-core-status 201 +rule-crd-path+ :method :post :object (rule-definition schema))))

(test transition-rules-compare-with-the-old-object
  (with-core-api (store path)
    (values store path)
    (rule-simple-definition "{\"rule\":\"self > oldSelf\"}")
    (let ((created (check-core-status 201 +rule-path+ :method :post :object (rule-object "one" "spec" (rule-spec "num" 10)))))
      (let ((lower (gr8s.resources::copy-core-object created)))
        (setf (gethash "num" (gethash "spec" lower)) 9)
        (let ((status (check-core-status 422 (concatenate 'string +rule-path+ "/one") :method :put :object lower)))
          (is (search "failed rule" (gethash "message" status)) "~A" (gethash "message" status))))
      (let ((higher (gr8s.resources::copy-core-object created)))
        (setf (gethash "num" (gethash "spec" higher)) 11)
        (check-core-status 200 (concatenate 'string +rule-path+ "/one") :method :put :object higher)))))

(test rules-honor-message-fields-and-ratchet-unchanged-values
  (with-core-api (store path)
    (values store path)
    ;; Empty strings mean unset, which is how Go's protobuf encodes them.
    (rule-simple-definition
     "{\"rule\":\"self != 8\",\"message\":\"\",\"messageExpression\":\"\",\"fieldPath\":\"\"},{\"rule\":\"self < 5\",\"message\":\"too big\",\"reason\":\"FieldValueForbidden\"},{\"rule\":\"self != 7\",\"messageExpression\":\"'seven is ' + 'out'\"}")
    (let ((status (check-core-status 422 +rule-path+ :method :post :object (rule-object "one" "spec" (rule-spec "num" 6)))))
      (is (search "Forbidden: too big" (gethash "message" status)) "~A" (gethash "message" status)))
    (let ((status (check-core-status 422 +rule-path+ :method :post :object (rule-object "one" "spec" (rule-spec "num" 7)))))
      (is (search "seven is out" (gethash "message" status)) "~A" (gethash "message" status)))))

(defun rule-cel (expression &rest bindings)
  "Evaluate EXPRESSION with library functions enabled."
  (let ((cl-cel::*cel-declared-variables* '("self")))
    (cl-cel::evaluate-cel-value (cl-cel::compile-cel-expression expression)
                              (loop for (name value) on bindings by #'cddr collect (cons name value)))))

(test cel-libraries-behave-as-kubernetes-documents
  ;; Strings
  (is (equal "b" (rule-cel "'abc'.charAt(1)")))
  (is (= 1 (rule-cel "'abcb'.indexOf('b')")))
  (is (= 3 (rule-cel "'abcb'.lastIndexOf('b')")))
  (is (equal "bc" (rule-cel "'abc'.substring(1)")))
  (is (equal "b" (rule-cel "'abc'.substring(1,2)")))
  (is (equal "aXc" (rule-cel "'abc'.replace('b','X')")))
  (is (equal "Xba" (rule-cel "'aba'.replace('a','X',1)")))
  (is (equalp #("a" "b,c") (rule-cel "'a,b,c'.split(',',2)")))
  (is (equal "a-b" (rule-cel "['a','b'].join('-')")))
  (is (equal "hi 1 true" (rule-cel "'hi %d %s'.format([dyn(1), dyn(true)])")))
  (is (eq t (rule-cel "'abc'.matches('^a.c$')")))
  (is (equal "12" (rule-cel "'a12b'.find('[0-9]+')")))
  (is (equalp #("1" "2") (rule-cel "'1a2'.findAll('[0-9]')")))
  ;; Lists
  (is (eq t (rule-cel "[1,2,3].isSorted()")))
  (is (= 6 (rule-cel "[1,2,3].sum()")))
  (is (= 1 (rule-cel "[3,1].min()")))
  (is (= 3 (rule-cel "[3,1].max()")))
  (is (= 1 (rule-cel "[3,1].indexOf(1)")))
  (is (equalp #(2 3) (rule-cel "[1,2,3].slice(1,3)")))
  (is (equalp #(1 2) (rule-cel "[1,2,1].distinct()")))
  (is (equalp #(1 2) (rule-cel "[2,1].sort()")))
  ;; Sets
  (is (eq t (rule-cel "sets.contains([1,2],[2])")))
  (is (eq t (rule-cel "sets.equivalent([1,2],[2,1])")))
  (is (eq t (rule-cel "sets.intersects([1,2],[2,3])")))
  ;; Uint, bytes, time
  (is (eq t (rule-cel "1u == 1")))
  (is (eq t (rule-cel "b'ab'.size() == 2")))
  (is (equal "ab" (rule-cel "string(b'ab')")))
  (is (eq t (rule-cel "timestamp('2024-01-02T03:04:05Z') < timestamp('2024-01-02T03:04:06Z')")))
  (is (= 2024 (rule-cel "timestamp('2024-01-02T03:04:05Z').getFullYear()")))
  (is (= 0 (rule-cel "timestamp('2024-01-02T03:04:05Z').getMonth()")))
  (is (= 2 (rule-cel "timestamp('2024-01-02T03:04:05Z').getDate()")))
  (is (equal "2024-01-02T03:04:06Z" (rule-cel "string(timestamp('2024-01-02T03:04:05Z') + duration('1s'))")))
  (is (= 5400 (rule-cel "duration('1h30m').getSeconds()")))
  ;; Two-variable comprehensions and optionals
  (is (eq t (rule-cel "[1,2].all(i, v, v == i + 1)")))
  (is (equalp #(0 2) (rule-cel "[1,2].transformList(i, v, i * v)")))
  (is (eq t (rule-cel "{'a': 1}.?a.hasValue()")))
  (is (= 7 (rule-cel "{'a': 1}.?b.orValue(7)")))
  (is (= 2 (rule-cel "optional.of(1).optMap(x, x + 1).value()")))
  (is (= 3 (rule-cel "cel.bind(x, 1, x + 2)")))
  ;; Quantity, URL, IP, CIDR, semver
  (is (eq t (rule-cel "quantity('1Gi').isGreaterThan(quantity('1M'))")))
  (is (= 1024 (rule-cel "quantity('1Ki').asInteger()")))
  (is (eq t (rule-cel "quantity('1').add(1).isLessThan(quantity('3'))")))
  (is (equal "https" (rule-cel "url('https://example.com:8/a?b=c').getScheme()")))
  (is (equal "8" (rule-cel "url('https://example.com:8/a').getPort()")))
  (is (eq t (rule-cel "isIP('1.2.3.4') && !isIP('1.2.3')")))
  (is (= 6 (rule-cel "ip('::1').family()")))
  (is (eq t (rule-cel "ip('::1').isLoopback()")))
  (is (eq t (rule-cel "cidr('10.0.0.0/8').containsIP('10.1.1.1')")))
  (is (eq t (rule-cel "cidr('10.0.0.0/8').containsCIDR('10.1.0.0/16')")))
  (is (= 8 (rule-cel "cidr('10.0.0.0/8').prefixLength()")))
  (is (eq t (rule-cel "semver('1.2.3').isGreaterThan(semver('1.2.3-rc1'))")))
  (is (= 1 (rule-cel "semver('v1', true).major()")))
  ;; Formats and JSON patch keys
  (is (eq t (rule-cel "!format.dns1123Label().validate('ok').hasValue()")))
  (is (eq t (rule-cel "format.dns1123Label().validate('NOT OK').hasValue()")))
  (is (equal "a~1b~0c" (rule-cel "jsonpatch.escapeKey('a/b~c')"))))

;; sortBy is the lists extension's macro: a stable sort on the key the expression computes.
(test cel-sort-by-orders-on-a-computed-key
  (is (equalp #(3 2 1) (rule-cel "[1,2,3].sortBy(x, -x)")))
  (is (equalp #("bb" "a" "cc") (rule-cel "['a','bb','cc'].sortBy(s, s == 'bb' ? 0 : 1)")))
  (is (eq t (rule-cel "[{'n': 2}, {'n': 1}].sortBy(m, m.n)[0].n == 1")))
  (signals cl-cel::cel-compile-error (cl-cel::compile-cel-expression "[1,2].sortBy(x, [x])"))
  (signals cl-cel::cel-evaluation-error (rule-cel "[dyn(1), dyn('a')].sortBy(x, x)")))

(test cel-time-zone-names-read-the-zone-database
  ;; CEL resolves named zones through cl-cel's own zone database, not the cron
  ;; library's, so inject the synthetic zone there.
  (let* ((switch (cron-at 2026 3 1 0 0))
         (zone (cl-cel::parse-tzif (synthetic-tzif (- switch cl-cel::+unix-epoch-universal+)) switch)))
    (bt:with-lock-held (cl-cel::*time-zones-lock*)
      (setf (gethash "Test/CelZone" cl-cel::*time-zones*) zone))
    ;; UTC+1 until 2026-03-01T00:00Z, UTC+2 after it.
    (is (= 0 (rule-cel "timestamp('2026-02-10T23:30:00Z').getHours('Test/CelZone')")))
    (is (= 11 (rule-cel "timestamp('2026-02-10T23:30:00Z').getDate('Test/CelZone')")))
    (is (= 1 (rule-cel "timestamp('2026-03-10T23:30:00Z').getHours('Test/CelZone')")))
    (is (= 23 (rule-cel "timestamp('2026-03-10T23:30:00Z').getHours('UTC')")))
    (is (= 18 (rule-cel "timestamp('2026-03-10T23:30:00Z').getHours('-05:00')")))
    (signals cl-cel::cel-evaluation-error (rule-cel "timestamp('2026-03-10T23:30:00Z').getHours('No/SuchZone')"))))

(test set-and-map-lists-compare-without-order
  (with-core-api (store path)
    (values store path)
    (check-core-status 201 "/api/v1/namespaces" :method :post
      :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Namespace" "metadata" (gr8s.resources::core-object "name" "default")))
    (check-core-status 201 +rule-crd-path+ :method :post
      :object (rule-definition
               "{\"type\":\"object\",\"properties\":{\"spec\":{\"type\":\"object\",
                 \"x-kubernetes-validations\":[{\"rule\":\"self.tags == ['a','b']\"},
                   {\"rule\":\"self.ports == [{'name':'x','port':'1'},{'name':'y','port':'2'}]\"},
                   {\"rule\":\"(self.tags + ['b','c']).size() == 3\"},
                   {\"rule\":\"(self.ports + [{'name':'x','port':'9'}]).exists(p, p.port == '9') && (self.ports + [{'name':'x','port':'9'}]).size() == 2\"}],
                 \"properties\":{
                   \"tags\":{\"type\":\"array\",\"x-kubernetes-list-type\":\"set\",\"items\":{\"type\":\"string\"}},
                   \"ports\":{\"type\":\"array\",\"x-kubernetes-list-type\":\"map\",\"x-kubernetes-list-map-keys\":[\"name\"],
                     \"items\":{\"type\":\"object\",\"required\":[\"name\"],
                       \"properties\":{\"name\":{\"type\":\"string\"},\"port\":{\"type\":\"string\"}}}}}}}}"))
    (check-core-status 201 +rule-path+ :method :post
      :object (rule-object "unordered" "spec"
                           (rule-spec "tags" #("b" "a")
                                      "ports" (vector (gr8s.resources::core-object "name" "y" "port" "2")
                                                      (gr8s.resources::core-object "name" "x" "port" "1")))))
    (let ((status (check-core-status 422 +rule-path+ :method :post
                    :object (rule-object "different" "spec"
                                         (rule-spec "tags" #("b" "c")
                                                    "ports" (vector (gr8s.resources::core-object "name" "y" "port" "3")
                                                                    (gr8s.resources::core-object "name" "x" "port" "1")))))))
      (is (search "self.tags == ['a','b']" (gethash "message" status)) "~A" (gethash "message" status))
      (is (search "self.ports ==" (gethash "message" status)) "~A" (gethash "message" status)))))

(test policy-expressions-share-a-runtime-budget
  (let ((program (cl-cel::compile-cel-expression "[1,2,3].all(x, x > 0)")))
    ;; Alone each expression has only its per-call limit.
    (is (eq t (cl-cel::evaluate-cel-condition program nil)))
    ;; A shared budget runs down across expressions, and once spent none of the rest runs.
    (let ((cell (list 1000)))
      (let ((cl-cel::*cel-shared-budget* cell)) (cl-cel::evaluate-cel-condition program nil))
      (let ((used (- 1000 (car cell))))
        (is (plusp used))
        (cl-cel::with-cel-budget ((+ (* 2 used) (floor used 2)))
          (is (eq t (cl-cel::evaluate-cel-condition program nil)))
          (is (eq t (cl-cel::evaluate-cel-condition program nil)))
          (signals cl-cel::cel-budget-exhausted (cl-cel::evaluate-cel-condition program nil))
          (signals cl-cel::cel-budget-exhausted (cl-cel::evaluate-cel-condition program nil)))))))

(test custom-resource-formats-and-patterns-are-enforced
  (with-core-api (store path)
    (values store path)
    (check-core-status 201 "/api/v1/namespaces" :method :post
      :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Namespace" "metadata" (gr8s.resources::core-object "name" "default")))
    (check-core-status 201 +rule-crd-path+ :method :post
      :object (rule-definition
               "{\"type\":\"object\",\"properties\":{
                 \"ip\":{\"type\":\"string\",\"format\":\"ipv4\"},
                 \"uuid\":{\"type\":\"string\",\"format\":\"uuid\"},
                 \"odd\":{\"type\":\"string\",\"format\":\"not-a-registered-format\"},
                 \"word\":{\"type\":\"string\",\"pattern\":\"^\\\\p{Lu}[[:lower:]]+$\"}}}"))
    (flet ((attempt (expected name &rest fields)
             (check-core-status expected +rule-path+ :method :post :object (apply #'rule-object name fields))))
      (attempt 201 "one" "ip" "1.2.3.4" "uuid" "123e4567-e89b-12d3-a456-426614174000" "odd" "anything" "word" "Hello")
      (attempt 422 "two" "ip" "1.2.3")
      (attempt 422 "three" "uuid" "nope")
      (attempt 422 "four" "word" "hello"))
    (check-core-status 422 +rule-crd-path+ :method :post
      :object (rule-definition "{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\",\"pattern\":\"(?=x)\"}}}" :plural "others"))))

(test policies-report-type-checking-in-status
  (with-core-api (store path)
    (values store path)
    (flet ((policy (name &rest validations)
             (check-core-status 201 "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies" :method :post
               :object (gr8s.resources::core-object
                        "apiVersion" "admissionregistration.k8s.io/v1" "kind" "ValidatingAdmissionPolicy"
                        "metadata" (gr8s.resources::core-object "name" name)
                        "spec" (gr8s.resources::core-object
                                "matchConstraints"
                                (gr8s.resources::core-object
                                 "resourceRules"
                                 (vector (gr8s.resources::core-object "apiGroups" #("apps") "apiVersions" #("v1")
                                                            "operations" #("CREATE") "resources" #("deployments"))))
                                "validations" (coerce validations 'vector))))))
      (let* ((good (policy "good" (gr8s.resources::core-object "expression" "object.spec.replicas > 1")))
             (status (gethash "status" good)))
        (is (= 1 (gethash "observedGeneration" status)))
        (is (hash-table-p (gethash "typeChecking" status)))
        (is (not (gethash "expressionWarnings" (gethash "typeChecking" status)))))
      (let* ((bad (policy "bad" (gr8s.resources::core-object "expression" "object.spec.replicas > '1'"
                                                   "messageExpression" "'wants replicas > 1, got ' + object.spec.replicas")
                          (gr8s.resources::core-object "expression" "object.spec.maxRetries < 10")))
             (warnings (gethash "expressionWarnings" (gethash "typeChecking" (gethash "status" bad)))))
        (is (= 3 (length warnings)))
        (is (equal "spec.validations[0].expression" (gethash "fieldRef" (aref warnings 0))))
        (is (search "found no matching overload for '_>_' applied to '(int, string)'" (gethash "warning" (aref warnings 0))))
        (is (equal "spec.validations[0].messageExpression" (gethash "fieldRef" (aref warnings 1))))
        (is (search "found no matching overload for '_+_' applied to '(string, int)'" (gethash "warning" (aref warnings 1))))
        (is (search "undefined field 'maxRetries'" (gethash "warning" (aref warnings 2))))))))

(test policies-use-the-authorizer-escape-key-and-audit-annotations
  (with-core-api (store path)
    (values store path)
    (check-core-status 201 "/api/v1/namespaces" :method :post
      :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Namespace" "metadata" (gr8s.resources::core-object "name" "alpha")))
    (check-core-status 201 "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies" :method :post
      :object (gr8s.resources::core-object
               "apiVersion" "admissionregistration.k8s.io/v1" "kind" "ValidatingAdmissionPolicy"
               "metadata" (gr8s.resources::core-object "name" "authz")
               "spec" (gr8s.resources::core-object
                       "matchConstraints"
                       (gr8s.resources::core-object
                        "resourceRules"
                        (vector (gr8s.resources::core-object "apiGroups" #("") "apiVersions" #("v1")
                                                   "operations" #("CREATE") "resources" #("configmaps"))))
                       "validations"
                       (vector (gr8s.resources::core-object
                                "expression"
                                "authorizer.group('').resource('secrets').namespace('alpha').check('get').allowed() && authorizer.requestResource.check('create').allowed() && jsonpatch.escapeKey('a/b') == 'a~1b'"
                                "message" "denied by authorizer"))
                       "auditAnnotations" (vector (gr8s.resources::core-object "key" "seen" "valueExpression" "object.metadata.name")))))
    (check-core-status 201 "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings" :method :post
      :object (gr8s.resources::core-object
               "apiVersion" "admissionregistration.k8s.io/v1" "kind" "ValidatingAdmissionPolicyBinding"
               "metadata" (gr8s.resources::core-object "name" "authz")
               "spec" (gr8s.resources::core-object "policyName" "authz" "validationActions" #("Deny"))))
    ;; The local listener acts as a cluster administrator, so every check passes.
    (check-core-status 201 "/api/v1/namespaces/alpha/configmaps" :method :post :object (core-fixture "ConfigMap" "one"))
    (check-core-status 422 "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies" :method :post
      :object (gr8s.resources::core-object
               "apiVersion" "admissionregistration.k8s.io/v1" "kind" "ValidatingAdmissionPolicy"
               "metadata" (gr8s.resources::core-object "name" "bad-key")
               "spec" (gr8s.resources::core-object
                       "matchConstraints" (gr8s.resources::core-object "resourceRules" #())
                       "auditAnnotations" (vector (gr8s.resources::core-object "key" "NOT OK" "valueExpression" "'x'")))))))

(test requests-classify-by-flow-schema-and-report-it
  (with-core-api (store path)
    (values store path)
    (gr8s.apiserver::reconcile-flowcontrol store)
    (let* ((admin (gr8s.resources::make-api-user-identity :username "system:admin" :groups #("system:masters" "system:authenticated")))
           (user (gr8s.resources::make-api-user-identity :username "noxu" :groups #("system:authenticated")))
           (other (gr8s.resources::make-api-user-identity :username "foo" :groups #("system:authenticated")))
           (exempt (gethash "uid" (gethash "metadata" (gr8s.resources::get-core-resource store "flowschemas" nil "exempt"))))
           (catch-all (gethash "uid" (gethash "metadata" (gr8s.resources::get-core-resource store "flowschemas" nil "catch-all")))))
      (is (equal exempt (gr8s.apiserver::flowcontrol-classify store admin "/api/v1/pods" :get)))
      (is (equal catch-all (gr8s.apiserver::flowcontrol-classify store other "/healthz" :get)))
      ;; catch-all distinguishes flows by user.
      (is (equal (format nil "catch-all~Cfoo" (code-char 0))
                 (nth-value 2 (gr8s.apiserver::flowcontrol-classify store other "/healthz" :get))))
      (check-core-status 201 "/apis/flowcontrol.apiserver.k8s.io/v1/prioritylevelconfigurations" :method :post
        :object (gr8s.resources::core-object "apiVersion" "flowcontrol.apiserver.k8s.io/v1" "kind" "PriorityLevelConfiguration"
                                   "metadata" (gr8s.resources::core-object "name" "test-level")
                                   "spec" (gr8s.resources::core-object "type" "Limited"
                                                             "limited" (gr8s.resources::core-object "nominalConcurrencyShares" 1
                                                                                          "limitResponse" (gr8s.resources::core-object "type" "Reject")))))
      (let* ((schema (check-core-status 201 "/apis/flowcontrol.apiserver.k8s.io/v1/flowschemas" :method :post
                       :object (gr8s.resources::core-object
                                "apiVersion" "flowcontrol.apiserver.k8s.io/v1" "kind" "FlowSchema"
                                "metadata" (gr8s.resources::core-object "name" "test-schema")
                                "spec" (gr8s.resources::core-object
                                        "matchingPrecedence" 1000
                                        "priorityLevelConfiguration" (gr8s.resources::core-object "name" "test-level")
                                        "rules" (vector (gr8s.resources::core-object
                                                         "subjects" (vector (gr8s.resources::core-object "kind" "User" "user" (gr8s.resources::core-object "name" "noxu")))
                                                         "nonResourceRules" (vector (gr8s.resources::core-object "verbs" #("*") "nonResourceURLs" #("*")))))))))
             (uid (gethash "uid" (gethash "metadata" schema))))
        (setf gr8s.apiserver::*flowcontrol-snapshot* nil)
        (is (equal uid (gr8s.apiserver::flowcontrol-classify store user "/healthz" :get)))
        (is (equal catch-all (gr8s.apiserver::flowcontrol-classify store user "/api/v1/pods" :get)))
        (is (equal catch-all (gr8s.apiserver::flowcontrol-classify store other "/healthz" :get)))
        (gr8s.apiserver::reconcile-flowcontrol store)
        (let ((condition (aref (gethash "conditions" (gethash "status" (gr8s.resources::get-core-resource store "flowschemas" nil "test-schema"))) 0)))
          (is (equal "Dangling" (gethash "type" condition)))
          (is (equal "False" (gethash "status" condition))))
        (is (search "apiserver_flowcontrol_nominal_limit_seats{priority_level=\"test-level\"} 100"
                    (gr8s.apiserver::flowcontrol-metrics-text store)))))
    (multiple-value-bind (body status headers) (drakma:http-request (core-api-url "/version"))
      (declare (ignore body))
      (is (= 200 status))
      (is (plusp (length (cdr (assoc :x-kubernetes-pf-flowschema-uid headers)))))
      (is (plusp (length (cdr (assoc :x-kubernetes-pf-prioritylevel-uid headers))))))))

(test custom-resource-failures-are-reported-together
  (with-core-api (store path)
    (values store path)
    (check-core-status 201 "/api/v1/namespaces" :method :post
      :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Namespace" "metadata" (gr8s.resources::core-object "name" "default")))
    (check-core-status 201 +rule-crd-path+ :method :post
      :object (rule-definition "{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\",\"enum\":[\"sentinel-a\"]},\"b\":{\"type\":\"string\",\"enum\":[\"sentinel-b\"]}}}"))
    (let* ((object (rule-object "one" "a" "x" "b" "y"))
           (metadata (gethash "metadata" object)))
      (setf (gethash "labels" metadata) (gr8s.resources::core-object "#inv/($%)/alid" ">htt$://"))
      (let* ((status (check-core-status 422 +rule-path+ :method :post :object object))
             (message (gethash "message" status)))
        (is (search "sentinel-a" message) "~A" message)
        (is (search "sentinel-b" message) "~A" message)))))

(test oneof-still-judges-branches-while-collecting
  (let ((schema (gr8s.resources::core-object "type" "object" "properties"
                  (gr8s.resources::core-object "x" (gr8s.resources::core-object "type" "integer" "anyOf"
                                            (vector (gr8s.resources::core-object "minimum" 5) (gr8s.resources::core-object "maximum" 1)))))))
    (is (hash-table-p (gr8s.resources::crd-validate-all (gr8s.resources::core-object "x" 7) schema "resource")))
    (signals kubernetes-error (gr8s.resources::crd-validate-all (gr8s.resources::core-object "x" 3) schema "resource"))))

;; As the per-node policy spec needs: a binding selects its namespace by the name label,
;; and a policy's denial comes before storage refuses a create that carries a resourceVersion.
(test policies-select-namespaces-by-name-and-deny-before-storage-checks
  (with-core-api (store path)
    (values store path)
    (check-core-status 201 "/api/v1/namespaces" :method :post
      :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Namespace" "metadata" (gr8s.resources::core-object "name" "alpha")))
    (check-core-status 201 "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies" :method :post
      :object (gr8s.resources::core-object
               "apiVersion" "admissionregistration.k8s.io/v1" "kind" "ValidatingAdmissionPolicy"
               "metadata" (gr8s.resources::core-object "name" "by-node")
               "spec" (gr8s.resources::core-object
                       "failurePolicy" "Fail"
                       "matchConstraints"
                       (gr8s.resources::core-object
                        "resourceRules"
                        (vector (gr8s.resources::core-object "apiGroups" #("") "apiVersions" #("v1")
                                                   "operations" #("CREATE" "UPDATE" "DELETE") "resources" #("configmaps"))))
                       "validations"
                       (vector (gr8s.resources::core-object "expression" "object.metadata.name != 'stale'"
                                                  "message" "no node association found for user")))))
    (check-core-status 201 "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings" :method :post
      :object (gr8s.resources::core-object
               "apiVersion" "admissionregistration.k8s.io/v1" "kind" "ValidatingAdmissionPolicyBinding"
               "metadata" (gr8s.resources::core-object "name" "by-node")
               "spec" (gr8s.resources::core-object
                       "policyName" "by-node" "validationActions" #("Deny")
                       "matchResources" (gr8s.resources::core-object
                                         "namespaceSelector"
                                         (gr8s.resources::core-object "matchLabels"
                                                            (gr8s.resources::core-object "kubernetes.io/metadata.name" "alpha"))))))
    (let ((object (core-fixture "ConfigMap" "stale")))
      (setf (gethash "resourceVersion" (gethash "metadata" object)) "12")
      (let ((status (check-core-status 422 "/api/v1/namespaces/alpha/configmaps" :method :post :object object)))
        (is (search "no node association found for user" (gethash "message" status)) "~A" (gethash "message" status))))
    ;; Another namespace is not selected, so storage refuses the revision itself.
    (check-core-status 201 "/api/v1/namespaces" :method :post
      :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Namespace" "metadata" (gr8s.resources::core-object "name" "beta")))
    (let ((object (core-fixture "ConfigMap" "stale")))
      (setf (gethash "resourceVersion" (gethash "metadata" object)) "12")
      (check-core-status 400 "/api/v1/namespaces/beta/configmaps" :method :post :object object))))

(test priority-levels-share-seats-and-queue-or-refuse-the-rest
  (flet ((level (name shares response)
           (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" name "uid" name)
                              "spec" (gr8s.resources::core-object "type" "Limited"
                                                        "limited" (gr8s.resources::core-object "nominalConcurrencyShares" shares
                                                                                     "limitResponse" response)))))
    ;; Nominal seats are each level's share of 600; exempt levels have no limit.
    (let ((limits (gr8s.apiserver::flowcontrol-level-limits
                   (list (level "big" 100 (gr8s.resources::core-object "type" "Reject"))
                         (level "small" 20 (gr8s.resources::core-object "type" "Queue"
                                                              "queuing" (gr8s.resources::core-object "queues" 2 "queueLengthLimit" 3)))
                         (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "exempt" "uid" "exempt")
                                            "spec" (gr8s.resources::core-object "type" "Exempt"))))))
      (is (equal '(500 0 0 0 0 nil) (gethash "big" limits)))
      (is (equal '(100 2 3 2 0 nil) (gethash "small" limits)))
      ;; It has no limit: its entry only lets its demand count when seats are reallocated.
      (is (eq :exempt (seventh (gethash "exempt" limits))))))
  ;; One seat and no queue: the second request is refused with 429. The waiter below runs
  ;; in its own thread, so the level is a fresh one in the shared table.
  (let ((level (format nil "test-level-~A" (gr8s.store::generate-uid))))
    (gr8s.apiserver::flowcontrol-acquire-seat level '(1 0 0 0))
    (handler-case (progn (gr8s.apiserver::flowcontrol-acquire-seat level '(1 0 0 0)) (is-false t "a second seat was given"))
      (gr8s.model::kubernetes-error (condition) (is (= 429 (gr8s.model::kubernetes-error-status-code condition)))))
    (gr8s.apiserver::flowcontrol-release-seat level '(1 0 0 0))
    (remhash level gr8s.apiserver::*flowcontrol-seats*))
  ;; With room in the queue, a waiter takes the seat when it is given back.
  (let* ((level (format nil "test-level-~A" (gr8s.store::generate-uid)))
         (entry '(1 1 1 1))
         (first (gr8s.apiserver::flowcontrol-acquire-seat level entry "a"))
         (taken nil)
         (waiter (bt:make-thread (lambda () (setf taken (list (gr8s.apiserver::flowcontrol-acquire-seat level entry "a")))))))
    (is-true (wait-until (lambda () (gr8s.apiserver::flowcontrol-waiting-p (gethash level gr8s.apiserver::*flowcontrol-seats*)))
                         :timeout 5))
    (is-false taken)
    (gr8s.apiserver::flowcontrol-release-seat level entry first)
    (bt:join-thread waiter)
    (is-true taken)
    (is (= 1 (gr8s.apiserver::flowcontrol-state-executing (gethash level gr8s.apiserver::*flowcontrol-seats*))))
    (gr8s.apiserver::flowcontrol-release-seat level entry (first taken))
    (is (= 0 (gr8s.apiserver::flowcontrol-state-executing (gethash level gr8s.apiserver::*flowcontrol-seats*))))
    (remhash level gr8s.apiserver::*flowcontrol-seats*)))

(test priority-levels-lend-idle-seats-and-zero-share-levels-borrow
  (flet ((level (name shares &rest fields)
           (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" name "uid" name)
                                        "spec" (gr8s.resources::core-object
                                                "type" "Limited"
                                                "limited" (apply #'gr8s.resources::core-object
                                                                 "nominalConcurrencyShares" shares
                                                                 "limitResponse" (gr8s.resources::core-object "type" "Reject")
                                                                 fields)))))
    ;; Every level's shares count, the Exempt one's included; lending and borrowing are
    ;; percentages of a level's nominal seats, rounded; no shares, no seats of its own. The
    ;; Exempt level is in the table too, for its demand to claim seats.
    (let* ((levels (list (level "lender" 3 "lendablePercent" 50)
                         (level "capped" 1 "borrowingLimitPercent" 50)
                         (level "zero" 0)
                         (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "exempt" "uid" "exempt")
                                                      "spec" (gr8s.resources::core-object
                                                              "type" "Exempt"
                                                              "exempt" (gr8s.resources::core-object "nominalConcurrencyShares" 2)))))
           (limits (gr8s.apiserver::flowcontrol-level-limits levels)))
      (is (equal '(300 0 0 0 150 nil) (gethash "lender" limits)))
      (is (equal '(100 0 0 0 0 50) (gethash "capped" limits)))
      (is (equal '(0 0 0 0 0 nil) (gethash "zero" limits)))
      (is (equal '(200 0 0 0 0 nil :exempt) (gethash "exempt" limits)))
      (is (= 200 (gr8s.apiserver::flowcontrol-nominal-seats (fourth levels) levels)))))
  ;; Upstream's computeConcurrencyAllocation: shares in proportion to targets, within bounds.
  (flet ((near (expected actual) (every (lambda (e a) (< (abs (- e a)) 1d-6)) expected actual)))
    (is (near '(10/3 20/3) (gr8s.apiserver::flowcontrol-allocate 10 '((1 0 10) (2 0 10)))))
    (is (near '(2 8) (gr8s.apiserver::flowcontrol-allocate 10 '((5 0 2) (5 0 100)))))
    (is (near '(4 2) (gr8s.apiserver::flowcontrol-allocate 6 '((4 4 10) (6 0 10)))))
    (is (near '(1 1) (gr8s.apiserver::flowcontrol-allocate 2 '((5 1 9) (5 1 9))))))
  ;; A level starts with half its lendable seats lent, as a new queue set does.
  (let ((state (gr8s.apiserver::make-flowcontrol-level-state)))
    (is (= 8 (gr8s.apiserver::flowcontrol-current-limit state '(10 0 0 0 4 nil)))))
  ;; A zero-share level runs one request when nothing else runs, as upstream lets a request
  ;; wider than the limit through then; once seats are reallocated from demand, it borrows the
  ;; seats an idle level lends.
  (let* ((lender (format nil "test-lender-~A" (gr8s.store::generate-uid)))
         (borrower (format nil "test-borrower-~A" (gr8s.store::generate-uid)))
         (limits (make-hash-table :test #'equal)))
    (setf (gethash lender limits) '(4 0 0 0 4 nil)
          (gethash borrower limits) '(0 0 0 0 0 nil))
    (flet ((refused-p (level)
             (handler-case (progn (gr8s.apiserver::flowcontrol-acquire-seat level (gethash level limits) nil limits) nil)
               (gr8s.model::kubernetes-error (condition) (= 429 (gr8s.model::kubernetes-error-status-code condition)))))
           (limit (level) (gr8s.apiserver::flowcontrol-state-current-limit (gethash level gr8s.apiserver::*flowcontrol-seats*))))
      (let ((first (gr8s.apiserver::flowcontrol-acquire-seat borrower (gethash borrower limits) nil limits)))
        (is-true (refused-p borrower))
        (sleep 0.05)
        (bt:with-lock-held (gr8s.apiserver::*flowcontrol-seats-lock*)
          (gr8s.apiserver::flowcontrol-reallocate limits))
        ;; The busy level gets the four seats the idle one may lend.
        (is (= 4 (limit borrower)))
        (is (= 0 (limit lender)))
        (let ((more (loop repeat 3 collect (gr8s.apiserver::flowcontrol-acquire-seat borrower (gethash borrower limits) nil limits))))
          (is-true (refused-p borrower))
          (dolist (ticket more) (gr8s.apiserver::flowcontrol-release-seat borrower (gethash borrower limits) ticket limits)))
        (gr8s.apiserver::flowcontrol-release-seat borrower (gethash borrower limits) first limits))
      ;; An Exempt level's demand comes first: it keeps what it used, and the rest is shared.
      (let ((exempt (format nil "test-exempt-~A" (gr8s.store::generate-uid))))
        (setf (gethash exempt limits) '(0 0 0 0 0 nil :exempt))
        (let ((tickets (loop repeat 3 collect (gr8s.apiserver::flowcontrol-acquire-exempt-seats exempt 1))))
          (sleep 0.05)
          (bt:with-lock-held (gr8s.apiserver::*flowcontrol-seats-lock*)
            (gr8s.apiserver::flowcontrol-reallocate limits))
          ;; As upstream, the limited levels still share the nominal sum once that leaves room.
          (is (= 3 (limit exempt)))
          (is (= 4 (+ (limit lender) (limit borrower))))
          (dolist (ticket tickets) (gr8s.apiserver::flowcontrol-release-seat exempt (gethash exempt limits) ticket limits)))
        (remhash exempt gr8s.apiserver::*flowcontrol-seats*)))
    (remhash lender gr8s.apiserver::*flowcontrol-seats*)
    (remhash borrower gr8s.apiserver::*flowcontrol-seats*)))

(test wide-list-requests-take-more-seats
  ;; Upstream's size-based list estimate, served from memory: a seat per 100KB the objects
  ;; take, at most 1MB of them, at least one and within the level.
  (is (= 1 (gr8s.apiserver::flowcontrol-list-width 0 0 100)))
  (is (= 1 (gr8s.apiserver::flowcontrol-list-width 100 1000 100)))
  (is (= 3 (gr8s.apiserver::flowcontrol-list-width 201 1000 100)))
  (is (= 10 (gr8s.apiserver::flowcontrol-list-width 50000 1000 100)))
  (is (= 4 (gr8s.apiserver::flowcontrol-list-width 50000 1000 4)))
  (with-temporary-store (store path)
    (values path)
    (dotimes (index 3)
      (gr8s.resources::create-core-resource
       store "configmaps" (gr8s.resources::core-object "apiVersion" "v1" "kind" "ConfigMap"
                                                       "metadata" (gr8s.resources::core-object "name" (format nil "c~D" index)))
       "default"))
    (is (= 3 (gr8s.apiserver::flowcontrol-stored-object-count store "configmaps")))
    (let ((size (gr8s.apiserver::flowcontrol-average-object-size store "configmaps")))
      (is (< 50 size 500))))
  ;; A wide request takes as many seats, and one wider than what is free waits for them.
  (let* ((level (format nil "test-wide-~A" (gr8s.store::generate-uid)))
         (entry '(4 1 4 1 0 nil))
         (narrow (gr8s.apiserver::flowcontrol-acquire-seat level entry "a" nil 1))
         (wide (gr8s.apiserver::flowcontrol-acquire-seat level entry "a" nil 3))
         (state (gethash level gr8s.apiserver::*flowcontrol-seats*)))
    (is (= 4 (gr8s.apiserver::flowcontrol-state-executing state)))
    (is (= 3 (third wide)))
    (gr8s.apiserver::flowcontrol-release-seat level entry wide)
    (is (= 1 (gr8s.apiserver::flowcontrol-state-executing state)))
    (let* ((taken nil)
           (second-wide (gr8s.apiserver::flowcontrol-acquire-seat level entry "a" nil 3))
           (waiter (bt:make-thread (lambda () (setf taken (gr8s.apiserver::flowcontrol-acquire-seat level entry "a" nil 2))))))
      ;; 1 + 3 seats taken: the next request, two wide, waits.
      (is-true (wait-until (lambda () (bt:with-lock-held (gr8s.apiserver::*flowcontrol-seats-lock*)
                                        (gr8s.apiserver::flowcontrol-waiting-p state)))
                           :timeout 5))
      (gr8s.apiserver::flowcontrol-release-seat level entry second-wide)
      (bt:join-thread waiter)
      (is (= 2 (third taken)))
      (is (= 3 (gr8s.apiserver::flowcontrol-state-executing state)))
      (gr8s.apiserver::flowcontrol-release-seat level entry taken)
      (gr8s.apiserver::flowcontrol-release-seat level entry narrow)
      (is (= 0 (gr8s.apiserver::flowcontrol-state-executing state))))
    (remhash level gr8s.apiserver::*flowcontrol-seats*)))

(test mutating-requests-take-seats-for-their-watchers
  ;; Upstream's mutating work estimator: nothing extra below ten watchers, then a seat per ten,
  ;; at most ten and the level's seats, held 5ms per seat of the whole work after the request.
  (is (equal '(0 0) (multiple-value-list (gr8s.apiserver::flowcontrol-mutating-estimate 9 100))))
  (is (equal '(1 1/200) (multiple-value-list (gr8s.apiserver::flowcontrol-mutating-estimate 10 100))))
  (is (equal '(3 1/200) (multiple-value-list (gr8s.apiserver::flowcontrol-mutating-estimate 25 100))))
  (is (equal '(10 1/100) (multiple-value-list (gr8s.apiserver::flowcontrol-mutating-estimate 200 100))))
  (is (equal '(2 1/20) (multiple-value-list (gr8s.apiserver::flowcontrol-mutating-estimate 200 2))))
  ;; Watches are counted per resource, not per subresource, while they are open.
  (let ((inside nil))
    (gr8s.apiserver::call-with-flowcontrol-watch-counted
     "apps" "deployments/status"
     (lambda () (setf inside (gr8s.apiserver::flowcontrol-watch-count "apps" "deployments"))))
    (is (= 1 inside))
    (is (= 0 (gr8s.apiserver::flowcontrol-watch-count "apps" "deployments")))))

(test priority-levels-queue-flows-fairly
  ;; Upstream's shuffle-sharding dealer: distinct queues, as its Deal computes them.
  (is (equal '(3 1) (gr8s.apiserver::flowcontrol-deal-hand 7 4 2)))
  (loop repeat 50
        for hand = (gr8s.apiserver::flowcontrol-deal-hand (random (expt 2 64)) 64 8)
        do (is (and (= 8 (length (remove-duplicates hand))) (every (lambda (card) (< -1 card 64)) hand))))
  ;; One seat, four queues of two, hands of one: a busy flow fills only its own queue, and
  ;; the freed seat goes to the queue with nothing running, though its request came later.
  (let* ((level (format nil "test-level-~A" (gr8s.store::generate-uid)))
         (entry '(1 4 2 1))
         (queue-of (lambda (flow) (first (gr8s.apiserver::flowcontrol-deal-hand
                                          (gr8s.apiserver::flowcontrol-flow-hash flow) 4 1))))
         (busy "busy")
         (other (loop for n from 0 for flow = (format nil "other-~D" n)
                      unless (= (funcall queue-of flow) (funcall queue-of busy)) return flow))
         (order '()) (order-lock (bt:make-lock))
         (running (gr8s.apiserver::flowcontrol-acquire-seat level entry busy)))
    (flet ((request (flow)
             (bt:make-thread
              (lambda ()
                (let ((index (gr8s.apiserver::flowcontrol-acquire-seat level entry flow)))
                  (bt:with-lock-held (order-lock) (push flow order))
                  (gr8s.apiserver::flowcontrol-release-seat level entry index)))))
           (waiting ()
             (bt:with-lock-held (gr8s.apiserver::*flowcontrol-seats-lock*)
               (loop for queue being the hash-values of (gr8s.apiserver::flowcontrol-state-queues
                                                         (gethash level gr8s.apiserver::*flowcontrol-seats*))
                     sum (length (gr8s.apiserver::flowcontrol-queue-waiting queue))))))
      (let ((threads (list (request busy) (request busy))))
        (is-true (wait-until (lambda () (= 2 (waiting))) :timeout 5))
        ;; Its queue is full: the busy flow's next request is refused...
        (handler-case (progn (gr8s.apiserver::flowcontrol-acquire-seat level entry busy) (is-false t "the busy flow's queue overflowed"))
          (gr8s.model::kubernetes-error (condition) (is (= 429 (gr8s.model::kubernetes-error-status-code condition)))))
        ;; ...while another flow still gets a place, and goes first.
        (push (request other) threads)
        (is-true (wait-until (lambda () (= 3 (waiting))) :timeout 5))
        (gr8s.apiserver::flowcontrol-release-seat level entry running)
        (mapc #'bt:join-thread threads)
        (is (equal other (car (last order))))
        (is (= 3 (length order)))))
    (remhash level gr8s.apiserver::*flowcontrol-seats*)))

(test policies-deny-before-storage-reports-a-name-in-use
  ;; Upstream's storage reports AlreadyExists only after validating admission has run.
  (with-core-api (store path)
    (values store path)
    (check-core-status 201 "/api/v1/namespaces" :method :post
      :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Namespace" "metadata" (gr8s.resources::core-object "name" "alpha")))
    (check-core-status 201 "/api/v1/namespaces/alpha/configmaps" :method :post :object (core-fixture "ConfigMap" "taken"))
    (check-core-status 201 "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies" :method :post
      :object (gr8s.resources::core-object
               "apiVersion" "admissionregistration.k8s.io/v1" "kind" "ValidatingAdmissionPolicy"
               "metadata" (gr8s.resources::core-object "name" "no-taken")
               "spec" (gr8s.resources::core-object
                       "matchConstraints" (gr8s.resources::core-object
                                           "resourceRules" (vector (gr8s.resources::core-object "apiGroups" #("") "apiVersions" #("v1")
                                                                                      "operations" #("CREATE") "resources" #("configmaps"))))
                       "validations" (vector (gr8s.resources::core-object "expression" "object.metadata.name != 'taken'"
                                                                "message" "that name is not for you")))))
    (check-core-status 201 "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings" :method :post
      :object (gr8s.resources::core-object
               "apiVersion" "admissionregistration.k8s.io/v1" "kind" "ValidatingAdmissionPolicyBinding"
               "metadata" (gr8s.resources::core-object "name" "no-taken")
               "spec" (gr8s.resources::core-object "policyName" "no-taken" "validationActions" #("Deny"))))
    (let ((status (check-core-status 422 "/api/v1/namespaces/alpha/configmaps" :method :post :object (core-fixture "ConfigMap" "taken"))))
      (is (search "that name is not for you" (gethash "message" status)) "~A" (gethash "message" status)))
    ;; Admitted, the name in use is still refused.
    (check-core-status 201 "/api/v1/namespaces/alpha/configmaps" :method :post :object (core-fixture "ConfigMap" "free"))
    (check-core-status 409 "/api/v1/namespaces/alpha/configmaps" :method :post :object (core-fixture "ConfigMap" "free"))))

(test fair-queuing-dispatches-by-virtual-finish-time
  ;; Upstream's queue set: virtual time advances at the seats asked for, at most the level's,
  ;; per active queue; a queue's next request starts at its next dispatch time, which grows by
  ;; each request's work, and the queue whose head would finish first goes next.
  (let* ((level (format nil "test-virtual-~A" (gr8s.store::generate-uid)))
         (entry '(1 8 4 1))
         (queue-of (lambda (flow) (first (gr8s.apiserver::flowcontrol-deal-hand
                                          (gr8s.apiserver::flowcontrol-flow-hash flow) 8 1))))
         (heavy "heavy")
         (light (loop for n from 0 for flow = (format nil "light-~D" n)
                      unless (= (funcall queue-of flow) (funcall queue-of heavy)) return flow))
         (order '()) (order-lock (bt:make-lock))
         (running (gr8s.apiserver::flowcontrol-acquire-seat level entry "blocker")))
    (flet ((request (flow work)
             (bt:make-thread
              (lambda ()
                (let ((ticket (gr8s.apiserver::flowcontrol-acquire-seat level entry flow nil 1 work)))
                  (bt:with-lock-held (order-lock) (push flow order))
                  (gr8s.apiserver::flowcontrol-release-seat level entry ticket)))))
           (waiting ()
             (bt:with-lock-held (gr8s.apiserver::*flowcontrol-seats-lock*)
               (loop for queue being the hash-values of (gr8s.apiserver::flowcontrol-state-queues
                                                         (gethash level gr8s.apiserver::*flowcontrol-seats*))
                     sum (length (gr8s.apiserver::flowcontrol-queue-waiting queue))))))
      ;; The heavy flow queues a request of much work first; the light one a cheap one after.
      (let ((threads (list (request heavy 10d0))))
        (is-true (wait-until (lambda () (= 1 (waiting))) :timeout 5))
        (push (request light 0.003d0) threads)
        (is-true (wait-until (lambda () (= 2 (waiting))) :timeout 5))
        (gr8s.apiserver::flowcontrol-release-seat level entry running)
        (mapc #'bt:join-thread threads)
        ;; The cheap request would finish first, so it goes first though it came later.
        (is (equal (list heavy light) order))))
    (remhash level gr8s.apiserver::*flowcontrol-seats*)))

(test watches-hold-seats-only-while-they-initialize
  ;; As upstream's filter: a watch in a limited level takes its seats until it signals that it
  ;; has sent its initial events, and is counted as an open watch until it ends.
  (with-temporary-store (store path)
    (values path)
    (let* ((level (format nil "test-watch-~A" (gr8s.store::generate-uid)))
           (entry '(2 1 4 1 0 nil))
           (limits (make-hash-table :test #'equal))
           (seen '()))
      (setf (gethash level limits) entry)
      (flet ((executing () (gr8s.apiserver::flowcontrol-state-executing (gethash level gr8s.apiserver::*flowcontrol-seats*))))
        (gr8s.apiserver::flowcontrol-call-with-watch
         store "/api/v1/configmaps" level limits entry "" "configmaps"
         (lambda ()
           (push (list :initializing (executing) (gr8s.apiserver::flowcontrol-watch-count "" "configmaps")) seen)
           (gr8s.apiserver::flowcontrol-note-watch-initialized)
           ;; Signalled twice, it gives the seats back once.
           (gr8s.apiserver::flowcontrol-note-watch-initialized)
           (push (list :streaming (executing) (gr8s.apiserver::flowcontrol-watch-count "" "configmaps")) seen)))
        (is (equal '((:initializing 1 1) (:streaming 0 1)) (reverse seen)))
        (is (= 0 (executing)))
        (is (= 0 (gr8s.apiserver::flowcontrol-watch-count "" "configmaps")))
        ;; A handler that ends without signalling still gives them back.
        (gr8s.apiserver::flowcontrol-call-with-watch store "/api/v1/configmaps" level limits entry "" "configmaps"
                                                     (lambda () nil))
        (is (= 0 (executing))))
      (remhash level gr8s.apiserver::*flowcontrol-seats*))))

(test cel-authorizer-checks-carry-field-and-label-selectors
  ;; KEP-4601: as upstream's authz library, a resource check takes selectors, which reach the
  ;; authorizer with the rest of its attributes.
  (let* ((seen nil)
         (cl-cel::*cel-authorizer-check* (lambda (attributes verb) (setf seen (list attributes verb)) t))
         (program (cl-cel::compile-cel-expression
                   "authorizer.group('').resource('pods').fieldSelector('spec.nodeName=n1').labelSelector('app=web').check('list').allowed()")))
    (is-true (cl-cel::evaluate-cel-value program (list (cons "authorizer" (cl-cel::cel-opaque :authorizer nil)))))
    (is (equal "list" (second seen)))
    (is (equal "spec.nodeName=n1" (getf (first seen) :field-selector)))
    (is (equal "app=web" (getf (first seen) :label-selector)))
    (is (equal "pods" (getf (first seen) :resource)))))
