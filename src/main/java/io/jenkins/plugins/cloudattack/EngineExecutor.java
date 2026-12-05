package io.jenkins.plugins.cloudattack;

import hudson.FilePath;
import hudson.Launcher;
import hudson.model.Run;
import hudson.model.TaskListener;
import java.io.IOException;
import java.time.Duration;

/**
 * CAJ2 execution seam. Implementations must launch only through Jenkins'
 * assigned agent Launcher and workspace FilePath, enforce timeout/output bounds,
 * terminate on cancellation, and return the explicit engine status.
 */
public interface EngineExecutor {
    EngineExecutionResult execute(
            EngineInstallation installation,
            EngineCommand command,
            Run<?, ?> run,
            FilePath workspace,
            Launcher launcher,
            Duration timeout,
            int maximumOutputBytes,
            TaskListener listener)
            throws IOException, InterruptedException;
}
