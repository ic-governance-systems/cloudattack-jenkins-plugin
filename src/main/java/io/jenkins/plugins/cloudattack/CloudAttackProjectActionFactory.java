package io.jenkins.plugins.cloudattack;

import hudson.Extension;
import hudson.model.AbstractProject;
import hudson.model.Action;
import hudson.model.TransientProjectActionFactory;
import java.util.Collection;
import java.util.List;

/** Adds the native security history page to Jenkins projects. */
@Extension
public final class CloudAttackProjectActionFactory extends TransientProjectActionFactory {
    @Override
    public Collection<? extends Action> createFor(AbstractProject target) {
        return List.of(new CloudAttackProjectAction(target));
    }
}
