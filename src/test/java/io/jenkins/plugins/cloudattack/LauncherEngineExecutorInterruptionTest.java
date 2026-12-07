package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.io.IOException;
import org.junit.jupiter.api.Test;

class LauncherEngineExecutorInterruptionTest {
    @Test
    void recognizesRemotingWrappedInterruptionWithoutMisclassifyingOrdinaryFailures() {
        InterruptedException channelInterruption = new InterruptedException("remote channel wait interrupted");
        RuntimeException remotingFailure =
                new IllegalStateException("remote process startup failed", channelInterruption);

        InterruptedException normalized = LauncherEngineExecutor.asInterruption(remotingFailure);

        assertNotNull(normalized);
        assertSame(remotingFailure, normalized.getCause());
        assertSame(channelInterruption, normalized.getCause().getCause());
        assertNull(LauncherEngineExecutor.asInterruption(new IOException("ordinary agent I/O failure")));
    }
}
