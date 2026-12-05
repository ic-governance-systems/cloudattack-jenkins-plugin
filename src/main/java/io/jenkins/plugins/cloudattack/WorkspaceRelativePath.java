package io.jenkins.plugins.cloudattack;

/** A syntactically validated workspace-relative path; callers must still check links when resolving it. */
public final class WorkspaceRelativePath {
    private final String value;

    private WorkspaceRelativePath(String value) {
        this.value = value;
    }

    public static WorkspaceRelativePath of(String input) {
        if (input == null) {
            throw new IllegalArgumentException("Enter a non-empty workspace-relative path.");
        }
        String value = input.replace('\\', '/');
        if (value.isBlank()) {
            throw new IllegalArgumentException("Enter a non-empty workspace-relative path.");
        }
        if (value.length() > 4096 || value.startsWith("/") || value.startsWith("-") || value.matches("^[A-Za-z]:.*")) {
            throw new IllegalArgumentException("Enter a valid workspace-relative file path.");
        }
        if (value.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("Control characters are not allowed in a path.");
        }
        for (String segment : value.split("/", -1)) {
            if (segment.isEmpty()) {
                throw new IllegalArgumentException("Empty path segments are not allowed.");
            }
            if (segment.equals("..")) {
                throw new IllegalArgumentException("Parent-directory segments are not allowed.");
            }
            if (segment.equals(".") || segment.endsWith(".") || segment.endsWith(" ")) {
                throw new IllegalArgumentException(
                        "Current-directory, trailing-period, and trailing-space segments are not allowed.");
            }
            if (segment.chars().anyMatch(c -> "<>:\"|?*".indexOf(c) >= 0)) {
                throw new IllegalArgumentException(
                        "This path contains a character that is not portable across supported agents.");
            }
            String deviceName = segment.split("\\.", 2)[0];
            if (deviceName.matches("(?i)CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]")) {
                throw new IllegalArgumentException("Reserved device names are not allowed in a path.");
            }
        }
        return new WorkspaceRelativePath(value);
    }

    public String value() {
        return value;
    }

    @Override
    public String toString() {
        return value;
    }
}
