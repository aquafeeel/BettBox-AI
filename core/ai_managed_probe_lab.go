//go:build ai_lab

package main

// A separate, visibly marked build is used only in the offline test VMs.
const managedLabBuild = true
const managedProbeURL = "http://192.0.2.20:18765/cdn-cgi/trace"
