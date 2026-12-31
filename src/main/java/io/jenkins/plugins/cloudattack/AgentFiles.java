package io.jenkins.plugins.cloudattack;

import hudson.FilePath;
import hudson.remoting.VirtualChannel;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.Serializable;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import jenkins.agents.ControllerToAgentFileCallable;

/** Agent-side filesystem checks. No input file contents are copied to the controller. */
final class AgentFiles {
    static final long MAX_INPUT_BYTES = 128L * 1024L * 1024L;
    static final long MAX_EXECUTABLE_BYTES = 512L * 1024L * 1024L;
    static final long MAX_POLICY_FILE_BYTES = 16L * 1024L * 1024L;
    static final int MAX_REPORT_BYTES = 16 * 1024 * 1024;

    private AgentFiles() {}

    static InputFileInfo validateInput(FilePath workspace, String relativePath)
            throws IOException, InterruptedException {
        return workspace.act(new ValidateInputCallable(relativePath));
    }

    static ExecutableInfo inspectExecutable(FilePath workspace, String executablePath)
            throws IOException, InterruptedException {
        return workspace.act(new InspectExecutableCallable(executablePath));
    }

    static PolicyFileInfo inspectPolicyFile(
            FilePath workspace, String directory, String filename, String expectedSha256)
            throws IOException, InterruptedException {
        return workspace.act(new InspectPolicyFileCallable(directory, filename, expectedSha256));
    }

    private static Path workspaceRoot(File workspace) throws IOException {
        return workspace.toPath().toRealPath();
    }

    private static Path resolveRelativeFile(
            Path root, String relative, long maximumBytes, boolean allowInternalSymbolicLinks)
            throws IOException, InterruptedException {
        Path submitted = Paths.get(relative);
        if (submitted.isAbsolute()) {
            throw new IOException("Input path is not workspace-relative.");
        }
        Path candidate = root.resolve(submitted).normalize();
        if (!candidate.startsWith(root)) {
            throw new IOException("Input escapes the workspace.");
        }
        FilePath rootFilePath = new FilePath((VirtualChannel) null, root.toString());
        Path cursor = root;
        for (Path part : root.relativize(candidate)) {
            cursor = cursor.resolve(part);
            if (!allowInternalSymbolicLinks && Files.isSymbolicLink(cursor)) {
                throw new IOException("Symbolic links are not allowed in this file path.");
            }
            Path real = cursor.toRealPath();
            String realRelativePath;
            try {
                realRelativePath = root.relativize(real).toString();
            } catch (IllegalArgumentException e) {
                throw new IOException("Input resolves outside the workspace.", e);
            }
            if (!rootFilePath.isDescendant(realRelativePath)) {
                throw new IOException("Input resolves outside the workspace.");
            }
            cursor = real;
        }
        if (!Files.isRegularFile(cursor, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Input is not a regular file.");
        }
        long size = Files.size(cursor);
        if (size > maximumBytes) {
            throw new IOException("Input exceeds the supported size limit.");
        }
        return cursor;
    }

    static final class InputFileInfo implements Serializable {
        private static final long serialVersionUID = 1L;
        private final long size;

        InputFileInfo(long size) {
            this.size = size;
        }

        long size() {
            return size;
        }
    }

    static final class ExecutableInfo implements Serializable {
        private static final long serialVersionUID = 1L;
        private final String canonicalPath;
        private final String sha256;

        ExecutableInfo(String canonicalPath, String sha256) {
            this.canonicalPath = canonicalPath;
            this.sha256 = sha256;
        }

        String canonicalPath() {
            return canonicalPath;
        }

        String sha256() {
            return sha256;
        }
    }

    static final class PolicyFileInfo implements Serializable {
        private static final long serialVersionUID = 1L;
        private final String canonicalPath;
        private final String sha256;

        PolicyFileInfo(String canonicalPath, String sha256) {
            this.canonicalPath = canonicalPath;
            this.sha256 = sha256;
        }

        String canonicalPath() {
            return canonicalPath;
        }

        String sha256() {
            return sha256;
        }
    }

    private static final class ValidateInputCallable implements ControllerToAgentFileCallable<InputFileInfo> {
        private static final long serialVersionUID = 1L;
        private final String relativePath;

        ValidateInputCallable(String relativePath) {
            this.relativePath = relativePath;
        }

        @Override
        public InputFileInfo invoke(File workspace, VirtualChannel channel) throws IOException, InterruptedException {
            Path root = workspaceRoot(workspace);
            Path input = resolveRelativeFile(root, relativePath, MAX_INPUT_BYTES, true);
            return new InputFileInfo(Files.size(input));
        }
    }

    private static final class InspectExecutableCallable implements ControllerToAgentFileCallable<ExecutableInfo> {
        private static final long serialVersionUID = 1L;
        private final String executablePath;

        InspectExecutableCallable(String executablePath) {
            this.executablePath = executablePath;
        }

        @Override
        public ExecutableInfo invoke(File workspace, VirtualChannel channel) throws IOException {
            Path configured = Paths.get(executablePath);
            if (!configured.isAbsolute()) {
                throw new IOException("Administrator engine path must be absolute on the agent.");
            }
            Path executable = configured.toRealPath();
            if (!Files.isRegularFile(executable) || !Files.isExecutable(executable)) {
                throw new IOException("Configured engine is missing or is not executable.");
            }
            long size = Files.size(executable);
            if (size <= 0 || size > MAX_EXECUTABLE_BYTES) {
                throw new IOException("Configured engine size is outside the supported limit.");
            }
            return new ExecutableInfo(executable.toString(), sha256(executable));
        }
    }

    private static final class InspectPolicyFileCallable implements ControllerToAgentFileCallable<PolicyFileInfo> {
        private static final long serialVersionUID = 1L;
        private final String directory;
        private final String filename;
        private final String expectedSha256;

        InspectPolicyFileCallable(String directory, String filename, String expectedSha256) {
            this.directory = directory;
            this.filename = filename;
            this.expectedSha256 = expectedSha256;
        }

        @Override
        public PolicyFileInfo invoke(File workspace, VirtualChannel channel) throws IOException, InterruptedException {
            Path configuredRoot = Paths.get(directory);
            if (!configuredRoot.isAbsolute()) {
                throw new IOException("Administrator policy directory must be absolute on the agent.");
            }
            Path root = configuredRoot.toRealPath();
            if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Administrator policy directory is missing or is not a directory.");
            }
            Path file = resolveRelativeFile(root, filename, MAX_POLICY_FILE_BYTES, false);
            String actualSha256 = sha256(file);
            if (expectedSha256 == null || !expectedSha256.equalsIgnoreCase(actualSha256)) {
                throw new IOException("Administrator policy file SHA-256 does not match its configured identity.");
            }
            return new PolicyFileInfo(file.toString(), actualSha256);
        }
    }

    private static String sha256(Path executable) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream input = Files.newInputStream(executable)) {
                byte[] buffer = new byte[32 * 1024];
                int bytesRead;
                while ((bytesRead = input.read(buffer)) != -1) {
                    digest.update(buffer, 0, bytesRead);
                }
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by the Java runtime.", e);
        }
    }
}
