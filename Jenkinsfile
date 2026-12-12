/*
 * Official ci.jenkins.io plugin build. Template source:
 * jenkinsci/archetypes/common-files/Jenkinsfile
 * at 1c4342ce1bd2dd969b64377cff28cd52d5172a2d.
 *
 * The shared buildPlugin step has no per-agent pre-test hook for provisioning
 * the separately maintained CloudAttack engine. The real-engine tests remain
 * fail-closed and require -Dcloudattack.test.engine; see
 * docs/hosting-compliance.md for this CI infrastructure limitation.
 */
buildPlugin(
  forkCount: '1C',
  useContainerAgent: true,
  configurations: [
    [platform: 'linux', jdk: 25],
    [platform: 'windows', jdk: 21],
])
