# Architecture

## CAJ1 components

The plugin is a Java Jenkins HPI. CloudAttackBuilder is registered as a Jenkins Builder through its DescriptorImpl extension. It uses Jenkins data binding for one workspace-relative input field and implements SimpleBuildStep so the eventual execution path can receive Run, FilePath, Launcher, environment, and TaskListener from Jenkins.

CAJ1 validates the configured path and fails the build with a fixed, safe message. It never resolves or opens the input file and never starts a process. There is no scanner implementation in this release.

EngineCommand is a typed argument value for the v1.1.0 scan inputs and output formats. EngineInstallation represents a resolved administrator-managed executable. EngineExecutor defines the future Jenkins-agent execution seam. CAJ1 provides no EngineInstallation provider and no EngineExecutor implementation.

## CAJ2 execution flow

1. An administrator provisions and selects a reviewed engine installation for an agent platform. The job cannot configure an executable path or URL.
2. The build step obtains its assigned workspace and Launcher from Jenkins.
3. The step confirms it is running on an agent and fails closed if the assigned executor is the controller or built-in node.
4. The step resolves configured input under the FilePath workspace, rejecting traversal and unsafe links.
5. The step builds a structured EngineCommand from validated options. It never concatenates a shell string.
6. An EngineExecutor starts the administrator-selected executable through the assigned agent Launcher, with a deadline, bounded output, cancellation, and explicit result mapping.
7. The Run records a distinct pass, gate block, execution error, timeout, or cancellation. Missing functionality and incomplete execution fail closed.

This is a design contract, not implemented CAJ2 behavior.

## Dependencies

Jenkins core APIs are supplied by the pinned plugin parent and BOM. The only production plugin dependency is Jenkins structs for the Pipeline symbol. Test Harness, Jenkins JUnit integration and JUnit Jupiter are test-scoped. No CloudAttack module, source, executable, network client, cloud SDK, or telemetry dependency is present.
