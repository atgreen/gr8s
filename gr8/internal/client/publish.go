// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"
)

// Published is a sandbox port gr8 serves on this host's loopback for the run.
type Published struct{ Host, Sandbox int }

// ParsePublish reads --publish's PORT or HOST:SANDBOX.
func ParsePublish(spec string) (Published, error) {
	host, sandbox, paired := strings.Cut(spec, ":")
	if !paired {
		sandbox = host
	}
	hostPort, err1 := strconv.Atoi(host)
	sandboxPort, err2 := strconv.Atoi(sandbox)
	if err1 != nil || err2 != nil || hostPort < 1 || hostPort > 65535 || sandboxPort < 1 || sandboxPort > 65535 {
		return Published{}, fmt.Errorf("--publish %s: want PORT or HOST:SANDBOX, each 1 to 65535", spec)
	}
	return Published{hostPort, sandboxPort}, nil
}

// publish serves each port on 127.0.0.1 alone, so only this machine reaches a dev
// server the command runs, until the returned stop is called (podster-rm2z). The
// connections go through the API server's pods/portforward into the Pod.
func publish(ctx context.Context, config *rest.Config, clientset kubernetes.Interface, pod *corev1.Pod,
	ports []Published) (func(), error) {
	if len(ports) == 0 {
		return func() {}, nil
	}
	transport, upgrader, err := spdy.RoundTripperFor(config)
	if err != nil {
		return nil, err
	}
	url := clientset.CoreV1().RESTClient().Post().Resource("pods").Namespace(pod.Namespace).
		Name(pod.Name).SubResource("portforward").URL()
	dialer := spdy.NewDialer(upgrader, &http.Client{Transport: transport}, "POST", url)
	var specs []string
	for _, port := range ports {
		specs = append(specs, fmt.Sprintf("%d:%d", port.Host, port.Sandbox))
	}
	stop, ready := make(chan struct{}), make(chan struct{})
	forwarder, err := portforward.NewOnAddresses(dialer, []string{"127.0.0.1"}, specs, stop, ready, io.Discard, io.Discard)
	if err != nil {
		return nil, err
	}
	failed := make(chan error, 1)
	go func() { failed <- forwarder.ForwardPorts() }()
	select {
	case <-ready:
	case err := <-failed:
		if err != nil && strings.Contains(err.Error(), "forbidden") {
			return nil, fmt.Errorf("publishing ports: %w (a grant from before gr8 published ports lacks it: run gr8 --setup)", err)
		}
		return nil, fmt.Errorf("publishing ports: %w", err)
	case <-ctx.Done():
		close(stop)
		return nil, ctx.Err()
	}
	for _, port := range ports {
		fmt.Fprintf(os.Stderr, "gr8: http://127.0.0.1:%d reaches the sandbox's port %d\n", port.Host, port.Sandbox)
	}
	var once bool
	return func() {
		if !once {
			once = true
			close(stop)
		}
	}, nil
}
