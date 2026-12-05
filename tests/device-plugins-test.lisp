;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
(in-package #:gr8s/tests)
(def-suite device-plugins :in gr8s)
(in-suite device-plugins)

(defun plugin-wire (type &rest fields)
  "Build a standard device-plugin message for the fixture."
  (apply #'make-instance (find-symbol type :gr8s.deviceplugin.v1beta1) fields))

(defun plugin-fixture (manager)
  "Advertise two distinct allocatable IDs for the same host device."
  (setf (gethash "devices.example.test/kvm" (gr8s.kubelet::device-plugin-manager-plugins manager))
        (gr8s.kubelet::make-device-plugin
         :resource "devices.example.test/kvm" :endpoint "/fixture.sock"
         :devices (list (plugin-wire "DEVICE" :id "kvm0" :health "Healthy")
                        (plugin-wire "DEVICE" :id "kvm1" :health "Healthy")))))

(test device-allocations-are-exclusive-durable-and-reused-on-retry
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((manager (gr8s.kubelet::make-device-plugin-manager path))
           (pod1 (gr8s.model::make-pod :uid "one" :name "one"))
           (pod2 (gr8s.model::make-pod :uid "two" :name "two"))
           (pod3 (gr8s.model::make-pod :uid "three" :name "three"))
           (container (gr8s.resources::core-object "name" "compute" "resources"
                        (gr8s.resources::core-object "limits" (gr8s.resources::core-object "devices.example.test/kvm" "1"))))
           (calls 0) (ids nil)
           (gr8s.kubelet::*device-plugin-call*
             (lambda (plugin method request type)
               (declare (ignore plugin type))
               (is (equal "Allocate" method))
               (incf calls)
               (push (gr8s.deviceplugin.v1beta1::devices-ids
                       (first (gr8s.deviceplugin.v1beta1::container-requests request))) ids)
               (plugin-wire "ALLOCATE-RESPONSE" :container-responses
                 (list (plugin-wire "CONTAINER-ALLOCATE-RESPONSE"
                         :envs '(("DEVICE_ENV" . "present"))
                         :devices (list (plugin-wire "DEVICE-SPEC" :host-path "/dev/kvm"
                                                      :container-path "/dev/kvm" :permissions "rw"))))))))
      (plugin-fixture manager)
      (let ((config (gr8s.kubelet::device-plugin-container-config manager pod1 container)))
        (is (equal '(("DEVICE_ENV" . "present")) (getf config :env)))
        (is (equal "/dev/kvm" (gr8s.cri.v1::host-path (first (getf config :devices))))))
      (gr8s.kubelet::device-plugin-container-config manager pod1 container)
      (is (= 1 calls))
      (gr8s.kubelet::device-plugin-container-config manager pod2 container)
      (is (equal '(("kvm1") ("kvm0")) ids))
      (signals gr8s.runtime::runtime-error
        (gr8s.kubelet::device-plugin-container-config manager pod3 container))
      (let ((restored (gr8s.kubelet::make-device-plugin-manager path)))
        (is (equal '(("devices.example.test/kvm" . "0")) (gr8s.kubelet::device-plugin-resource-entries restored)))
        (plugin-fixture restored)
        (gr8s.kubelet::device-plugin-container-config restored pod1 container)
        (is (= 2 calls))
        (gr8s.kubelet::release-plugin-devices restored pod1)
        (gr8s.kubelet::device-plugin-container-config restored pod3 container)
        (is (= 3 calls))
        (is (equal '("kvm0") (first ids)))
        (is (equal '(("devices.example.test/kvm" . "2")) (gr8s.kubelet::device-plugin-resource-entries restored)))))))

(test device-registry-is-a-real-unix-grpc-service-and-releases-its-socket
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((directory (merge-pathnames "plugins/" path))
           (manager (gr8s.kubelet::make-device-plugin-manager path :directory directory))
           (socket (merge-pathnames "kubelet.sock" directory)))
      (unwind-protect
           (progn
             (gr8s.kubelet::start-device-plugin-manager manager)
             (is-true (probe-file socket))
             (let ((channel (gr8s.protocol::make-unix-grpc-channel (namestring socket) :timeout 5)))
               (unwind-protect
                    (signals ag-grpc:grpc-status-error
                      (ag-grpc:call-unary channel "/v1beta1.Registration/Register"
                                  (plugin-wire "REGISTER-REQUEST" :version "wrong" :endpoint "bad.sock"
                                                                  :resource-name "devices.example.test/kvm")
                                  :response-type 'gr8s.deviceplugin.v1beta1::empty :timeout 5))
                 (ag-grpc:channel-close channel))))
        (gr8s.kubelet::stop-device-plugin-manager manager))
      (is-false (probe-file socket)))))

(test registered-plugins-stream-health-and-return-real-allocation-rpcs
  (with-temporary-store (store path)
    (declare (ignore store))
    ;; No render nodes, so the agent's own GPU plugin stays out of the inventory.
    (let* ((gr8s.kubelet::*dri-directory* (namestring (merge-pathnames "no-dri/" path)))
           (directory (merge-pathnames "registry/" path))
           (manager (gr8s.kubelet::make-device-plugin-manager path :directory directory))
           (allocated-ids nil)
           (plugin-server (gr8s.kubelet::make-device-plugin-manager
                           (merge-pathnames "fake-state/" path) :directory (merge-pathnames "fake/" path))))
      (unwind-protect
           (progn
             (gr8s.kubelet::start-device-plugin-manager manager)
             (gr8s.kubelet::start-device-plugin-manager plugin-server)
             (rename-file (merge-pathnames "kubelet.sock" (gr8s.kubelet::device-plugin-manager-directory plugin-server))
                          (merge-pathnames "fake.sock" directory))
             (setf (gr8s.kubelet::device-plugin-manager-socket-path plugin-server) (merge-pathnames "fake.sock" directory))
             (let ((server (gr8s.kubelet::device-plugin-manager-server plugin-server)))
               (ag-grpc:server-register-handler server "/v1beta1.DevicePlugin/ListAndWatch"
                 (lambda (request context stream)
                   (declare (ignore request context))
                   (ag-grpc:stream-send stream (plugin-wire "LIST-AND-WATCH-RESPONSE" :devices
                                                 (list (plugin-wire "DEVICE" :id "gpu0" :health "Healthy"))))
                   (loop while (gr8s.kubelet::device-plugin-manager-running plugin-server) do (sleep .05)))
                 :request-type 'gr8s.deviceplugin.v1beta1::empty
                 :response-type 'gr8s.deviceplugin.v1beta1::list-and-watch-response :server-streaming t)
               (ag-grpc:server-register-handler server "/v1beta1.DevicePlugin/Allocate"
                 (lambda (request context)
                   (declare (ignore context))
                   (setf allocated-ids (gr8s.deviceplugin.v1beta1::devices-ids
                                        (first (gr8s.deviceplugin.v1beta1::container-requests request))))
                   (plugin-wire "ALLOCATE-RESPONSE" :container-responses
                     (list (plugin-wire "CONTAINER-ALLOCATE-RESPONSE" :envs '(("ALLOCATED_GPU" . "gpu0"))))))
                 :request-type 'gr8s.deviceplugin.v1beta1::allocate-request
                 :response-type 'gr8s.deviceplugin.v1beta1::allocate-response))
             (let ((channel (gr8s.protocol::make-unix-grpc-channel (namestring (merge-pathnames "kubelet.sock" directory)) :timeout 5)))
               (unwind-protect
                    (ag-grpc:call-unary channel "/v1beta1.Registration/Register"
                      (plugin-wire "REGISTER-REQUEST" :version "v1beta1" :endpoint "fake.sock" :resource-name "devices.example.test/gpu")
                      :response-type 'gr8s.deviceplugin.v1beta1::empty :timeout 5)
                 (ag-grpc:channel-close channel)))
             (is-true (wait-until (lambda () (equal '(("devices.example.test/gpu" . "1"))
                                                    (gr8s.kubelet::device-plugin-resource-entries manager)))))
             (let ((config (gr8s.kubelet::device-plugin-container-config manager (gr8s.model::make-pod :uid "rpc-pod")
                             (gr8s.resources::core-object "name" "gpu" "resources" (gr8s.resources::core-object "limits"
                                                                                         (gr8s.resources::core-object "devices.example.test/gpu" "1"))))))
               (is (equal '(("ALLOCATED_GPU" . "gpu0")) (getf config :env)))
             (is (equal '("gpu0") allocated-ids))))
        (gr8s.kubelet::stop-device-plugin-manager manager)
        (gr8s.kubelet::stop-device-plugin-manager plugin-server)))))

(test the-agents-own-plugin-shares-the-gpu-render-nodes
  ;; podster-wv1w.16: gr8 sandboxes ask for gr8s.io/dri; every holder gets every render
  ;; node, read-write, and several Pods hold them at once.
  (with-temporary-store (store path)
    (declare (ignore store))
    (let ((manager (gr8s.kubelet::make-device-plugin-manager path))
          (container (gr8s.resources::core-object "name" "command" "resources"
                       (gr8s.resources::core-object "limits" (gr8s.resources::core-object "gr8s.io/dri" "1")))))
      (is (null (gr8s.kubelet::make-dri-device-plugin :render-nodes '())))
      (gr8s.kubelet::install-builtin-device-plugins
       manager :dri (gr8s.kubelet::make-dri-device-plugin
                     :render-nodes '("/dev/dri/renderD128" "/dev/dri/renderD129")
                     :nvidia-nodes '("/dev/nvidia-uvm" "/dev/nvidia0" "/dev/nvidiactl")))
      (is (equal (list (cons "gr8s.io/dri" (princ-to-string gr8s.kubelet::*gr8s-dri-slots*)))
                 (gr8s.kubelet::device-plugin-resource-entries manager)))
      (dolist (uid '("one" "two" "three"))
        (let ((devices (getf (gr8s.kubelet::device-plugin-container-config
                              manager (gr8s.model::make-pod :uid uid :name uid) container)
                             :devices)))
          (is (equal '("/dev/dri/renderD128" "/dev/dri/renderD129" "/dev/nvidia-uvm" "/dev/nvidia0" "/dev/nvidiactl")
                     (mapcar #'gr8s.cri.v1::host-path devices)))
          (is (every (lambda (device) (equal "rw" (gr8s.cri.v1::permissions device))) devices)))))))

(test the-nvidia-driver-nodes-are-found-beside-the-render-nodes
  (with-temporary-store (store path)
    (declare (ignore store))
    (let ((dev (namestring (merge-pathnames "dev/" path))))
      (ensure-directories-exist dev)
      (dolist (name '("nvidiactl" "nvidia0" "nvidia1" "nvidia-uvm" "nvidia-modeset" "nvidia-caps" "null"))
        (with-open-file (out (concatenate 'string dev name) :direction :output) (declare (ignore out))))
      (is (equal (mapcar (lambda (name) (concatenate 'string dev name))
                         '("nvidia-modeset" "nvidia-uvm" "nvidia0" "nvidia1" "nvidiactl"))
                 (gr8s.kubelet::nvidia-device-nodes dev)))
      (is (null (gr8s.kubelet::nvidia-device-nodes (namestring (merge-pathnames "none/" path))))))))

;; KEP-3573: a plugin offering GetPreferredAllocation chooses among the free devices, and the
;; Node's capacity counts every device while its allocatable counts the healthy ones.
(test plugins-choose-their-preferred-devices-and-capacity-counts-every-device
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((manager (gr8s.kubelet::make-device-plugin-manager path))
           (preferred-requests nil)
           (answer '("gpu3" "elsewhere" "gpu1"))
           (gr8s.kubelet::*device-plugin-call*
             (lambda (plugin method request type)
               (declare (ignore plugin type))
               (cond ((equal method "GetPreferredAllocation")
                      (push (first (gr8s.deviceplugin.v1beta1::container-requests request)) preferred-requests)
                      (plugin-wire "PREFERRED-ALLOCATION-RESPONSE"
                                   :container-responses (list (plugin-wire "CONTAINER-PREFERRED-ALLOCATION-RESPONSE"
                                                                           :device-ids answer))))
                     (t (plugin-wire "ALLOCATE-RESPONSE"
                                     :container-responses (list (plugin-wire "CONTAINER-ALLOCATE-RESPONSE")))))))
           (container (lambda (count)
                        (gr8s.resources::core-object "name" "compute" "resources"
                                                     (gr8s.resources::core-object "limits" (gr8s.resources::core-object "devices.example.test/gpu" count))))))
      (setf (gethash "devices.example.test/gpu" (gr8s.kubelet::device-plugin-manager-plugins manager))
            (gr8s.kubelet::make-device-plugin
             :resource "devices.example.test/gpu" :endpoint "/fixture.sock"
             :options (plugin-wire "DEVICE-PLUGIN-OPTIONS" :get-preferred-allocation-available t)
             :devices (list (plugin-wire "DEVICE" :id "gpu0" :health "Healthy")
                            (plugin-wire "DEVICE" :id "gpu1" :health "Healthy")
                            (plugin-wire "DEVICE" :id "gpu2" :health "Unhealthy")
                            (plugin-wire "DEVICE" :id "gpu3" :health "Healthy"))))
      (flet ((reserved (pod)
               (coerce (gethash "ids" (gethash "devices.example.test/gpu"
                                               (gethash "compute" (gethash (gr8s.model::pod-uid pod)
                                                                           (gr8s.kubelet::device-plugin-manager-allocations manager)))))
                       'list)))
        ;; Two of three healthy devices: the plugin's choice, without the device it can't have.
        (let ((pod (gr8s.model::make-pod :uid "one" :name "one")))
          (gr8s.kubelet::allocate-plugin-devices manager pod (funcall container "2"))
          (is (equal '("gpu3" "gpu1") (reserved pod)))
          (let ((request (first preferred-requests)))
            (is (equal '("gpu0" "gpu1" "gpu3") (gr8s.deviceplugin.v1beta1::available-device-ids request)))
            (is (= 2 (gr8s.deviceplugin.v1beta1::allocation-size request))))
          (gr8s.kubelet::release-plugin-devices manager pod))
        ;; A short answer is filled from the rest.
        (setf answer '("gpu3"))
        (let ((pod (gr8s.model::make-pod :uid "two" :name "two")))
          (gr8s.kubelet::allocate-plugin-devices manager pod (funcall container "2"))
          (is (equal '("gpu3" "gpu0") (reserved pod)))
          (gr8s.kubelet::release-plugin-devices manager pod))
        ;; With no choice to make, the plugin isn't asked.
        (setf preferred-requests nil)
        (let ((pod (gr8s.model::make-pod :uid "three" :name "three")))
          (gr8s.kubelet::allocate-plugin-devices manager pod (funcall container "3"))
          (is (null preferred-requests))
          (is (equal '("gpu0" "gpu1" "gpu3") (reserved pod)))))
      (is (equal '(("devices.example.test/gpu" . "4")) (gr8s.kubelet::device-plugin-capacity-entries manager)))
      (is (equal '(("devices.example.test/gpu" . "3")) (gr8s.kubelet::device-plugin-resource-entries manager)))))
  ;; On the Node: capacity every device, allocatable the healthy ones.
  (with-temporary-store (store path)
    (values path)
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "n1-id" :name "n1" :pod-cidr "10.88.1.0/24"))
    (gr8s.controllers::update-node-extended-resources store "n1" (gr8s.resources::core-object "devices.example.test/gpu" "3") :merge t)
    (gr8s.controllers::note-node-device-capacity store "n1" (gr8s.resources::core-object "devices.example.test/gpu" "4"))
    (let ((status (gethash "status" (gr8s.resources::node-api-object (gr8s.controllers::get-node store "n1")))))
      (is (equal "4" (gethash "devices.example.test/gpu" (gethash "capacity" status))))
      (is (equal "3" (gethash "devices.example.test/gpu" (gethash "allocatable" status)))))))
