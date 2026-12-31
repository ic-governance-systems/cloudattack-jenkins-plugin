package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import hudson.security.FullControlOnceLoggedInAuthorizationStrategy;
import hudson.security.HudsonPrivateSecurityRealm;
import hudson.security.csrf.DefaultCrumbIssuer;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import org.htmlunit.HttpMethod;
import org.htmlunit.Page;
import org.htmlunit.WebRequest;
import org.htmlunit.html.HtmlInput;
import org.htmlunit.html.HtmlPage;
import org.htmlunit.util.NameValuePair;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class CloudAttackStaplerCsrfHarnessTest {
    @Test
    void actualFormsUseCrumbProtectedPostValidationAndReadOnlyDropdownsStayPermissionGated(JenkinsRule j)
            throws Exception {
        HudsonPrivateSecurityRealm realm = new HudsonPrivateSecurityRealm(false);
        realm.createAccount("security-admin", "security-admin-password");
        j.jenkins.setSecurityRealm(realm);
        FullControlOnceLoggedInAuthorizationStrategy authorization = new FullControlOnceLoggedInAuthorizationStrategy();
        authorization.setAllowAnonymousRead(false);
        j.jenkins.setAuthorizationStrategy(authorization);
        j.jenkins.setCrumbIssuer(new DefaultCrumbIssuer(false));

        CloudAttackToolInstallation.DescriptorImpl toolDescriptor =
                j.jenkins.getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class);
        toolDescriptor.setInstallations(
                new CloudAttackToolInstallation("csrf-cli", "/opt/cloudattack", "1.1.0", "a".repeat(64), 120));
        CloudAttackPolicyInstallation.DescriptorImpl policyDescriptor =
                j.jenkins.getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class);
        policyDescriptor.setInstallations(new CloudAttackPolicyInstallation(
                "csrf-policy", "/opt/cloudattack/policies", "report-only", "HIGH", "block", null, null, null, null));

        var job = j.createFreeStyleProject("csrf-validation-job");
        job.getBuildersList().add(new CloudAttackBuilder("csrf-cli", "IAM_JSON", "plans/input.json"));

        List<ValidationEndpoint> endpoints = validationEndpoints(j);
        try (JenkinsRule.WebClient admin = j.createWebClient()) {
            admin.login("security-admin", "security-admin-password");
            admin.getOptions().setThrowExceptionOnFailingStatusCode(false);
            HtmlPage toolsPage = admin.goTo("configureTools/");
            assertTrue(toolsPage.asNormalizedText().contains("CloudAttack Community CLI"));
            assertTrue(toolsPage.asNormalizedText().contains("CloudAttack Security Policy"));
            for (String field : List.of(
                    "Installation name",
                    "Approved executable path on agents",
                    "Expected engine version",
                    "Expected executable SHA-256",
                    "Execution timeout (seconds)",
                    "Policy name",
                    "Trusted policy directory on agents",
                    "Gate mode",
                    "Minimum severity",
                    "Incomplete analysis")) {
                assertFormLabel(toolsPage, field, "global Tools page");
            }
            assertNotNull(toolsPage.getFirstByXPath("//input[@name='_.name' and @value='csrf-cli']"));
            assertNotNull(toolsPage.getFirstByXPath("//input[@name='_.home' and @value='/opt/cloudattack']"));
            assertNotNull(toolsPage.getFirstByXPath("//input[@name='_.expectedVersion' and @value='1.1.0']"));
            assertNotNull(
                    toolsPage.getFirstByXPath("//input[@name='_.expectedSha256' and @value='" + "a".repeat(64) + "']"));
            assertNotNull(toolsPage.getFirstByXPath("//input[@name='_.timeoutSeconds' and @value='120']"));
            assertNotNull(toolsPage.getFirstByXPath("//select[@name='_.mode']/option[@value='report-only']"));
            assertNotNull(toolsPage.getFirstByXPath("//select[@name='_.minimumSeverity']/option[@value='HIGH']"));
            assertNotNull(toolsPage.getFirstByXPath("//select[@name='_.incompleteAnalysis']/option[@value='block']"));
            HtmlPage jobPage = admin.goTo("job/csrf-validation-job/configure");
            assertFormLabel(jobPage, "Input path (workspace-relative)", "job configuration page");
            assertFormLabel(jobPage, "Input type", "job configuration page");
            assertFormLabel(jobPage, "Administrator-managed security policy", "job configuration page");
            assertNotNull(jobPage.getFirstByXPath("//option[@value='csrf-cli']"));
            assertNotNull(jobPage.getFirstByXPath("//option[@value='csrf-policy']"));
            assertNotNull(jobPage.getFirstByXPath("//option[@value='IAM_JSON']"));

            String crumbField = j.jenkins.getCrumbIssuer().getCrumbRequestField();
            HtmlInput crumbInput = toolsPage.getFirstByXPath("//input[@name='" + crumbField + "']");
            assertNotNull(crumbInput, "the real global Tools form includes Jenkins' session crumb");
            String crumb = crumbInput.getValueAttribute();
            assertFalse(crumb.isBlank(), "the real global Tools form renders a non-empty crumb");

            ValidationEndpoint first = endpoints.get(0);
            Page missingCrumb = admin.getPage(validationRequest(j, first, HttpMethod.POST, crumbField, null));
            assertEquals(
                    403, missingCrumb.getWebResponse().getStatusCode(), "session POST without a crumb is rejected");

            for (ValidationEndpoint endpoint : endpoints) {
                Page getResponse = admin.getPage(validationRequest(j, endpoint, HttpMethod.GET, crumbField, null));
                assertEquals(
                        404,
                        getResponse.getWebResponse().getStatusCode(),
                        endpoint.label() + " rejects GET after POST hardening");

                Page postResponse = admin.getPage(validationRequest(j, endpoint, HttpMethod.POST, crumbField, crumb));
                assertEquals(
                        200,
                        postResponse.getWebResponse().getStatusCode(),
                        endpoint.label() + " accepts an authorized POST carrying the current crumb");
            }

            assertDropdown(admin, j, builderUrl(j, "fillInstallationNameItems"), "csrf-cli");
            assertDropdown(admin, j, builderUrl(j, "fillInputTypeItems"), "IAM_JSON");
            assertDropdown(admin, j, builderUrl(j, "fillPolicyInstallationNameItems"), "csrf-policy");
            assertDropdown(admin, j, policyUrl(j, "fillModeItems"), "report-only");
            assertDropdown(admin, j, policyUrl(j, "fillMinimumSeverityItems"), "CRITICAL");
            assertDropdown(admin, j, policyUrl(j, "fillIncompleteAnalysisItems"), "block");
        }

        try (JenkinsRule.WebClient anonymous = j.createWebClient()) {
            anonymous.getOptions().setThrowExceptionOnFailingStatusCode(false);
            for (String dropdown : List.of(
                    builderUrl(j, "fillInstallationNameItems"),
                    builderUrl(j, "fillPolicyInstallationNameItems"),
                    builderUrl(j, "fillInputTypeItems"),
                    policyUrl(j, "fillModeItems"),
                    policyUrl(j, "fillMinimumSeverityItems"),
                    policyUrl(j, "fillIncompleteAnalysisItems"))) {
                Page deniedOptions = anonymous.getPage(new URL(j.getURL(), dropdown));
                int status = deniedOptions.getWebResponse().getStatusCode();
                assertTrue(status == 200 || status == 403, dropdown + " is either empty or permission-denied");
                String response = deniedOptions.getWebResponse().getContentAsString();
                for (String secretOption : List.of("csrf-cli", "csrf-policy", "report-only", "IAM_JSON")) {
                    assertFalse(response.contains(secretOption), dropdown + " does not disclose " + secretOption);
                }
            }
        }
    }

    private static List<ValidationEndpoint> validationEndpoints(JenkinsRule j) {
        String builder = builderUrl(j, "");
        String policy = policyUrl(j, "");
        String tool = toolUrl(j, "");
        List<ValidationEndpoint> endpoints = new ArrayList<>();
        endpoints.add(new ValidationEndpoint("CloudAttack input path", builder + "checkInputPath", "plans/input.json"));
        endpoints.add(new ValidationEndpoint("CloudAttack input type", builder + "checkInputType", "IAM_JSON"));
        endpoints.add(new ValidationEndpoint(
                "CloudAttack policy installation name", builder + "checkPolicyInstallationName", "csrf-policy"));
        endpoints.add(
                new ValidationEndpoint("CloudAttack installation name", builder + "checkInstallationName", "csrf-cli"));
        endpoints.add(new ValidationEndpoint(
                "CloudAttack exceptions digest", policy + "checkExceptionsSha256", "a".repeat(64)));
        endpoints.add(new ValidationEndpoint(
                "CloudAttack exceptions file", policy + "checkExceptionsFile", "exceptions.json"));
        endpoints.add(
                new ValidationEndpoint("CloudAttack baseline digest", policy + "checkBaselineSha256", "a".repeat(64)));
        endpoints.add(
                new ValidationEndpoint("CloudAttack baseline file", policy + "checkBaselineFile", "baseline.json"));
        endpoints.add(
                new ValidationEndpoint("CloudAttack incomplete analysis", policy + "checkIncompleteAnalysis", "block"));
        endpoints.add(new ValidationEndpoint("CloudAttack minimum severity", policy + "checkMinimumSeverity", "HIGH"));
        endpoints.add(new ValidationEndpoint("CloudAttack policy mode", policy + "checkMode", "report-only"));
        endpoints.add(new ValidationEndpoint("CloudAttack policy name", policy + "checkName", "csrf-policy"));
        endpoints.add(new ValidationEndpoint("CloudAttack tool timeout", tool + "checkTimeoutSeconds", "120"));
        endpoints.add(
                new ValidationEndpoint("CloudAttack expected digest", tool + "checkExpectedSha256", "a".repeat(64)));
        endpoints.add(new ValidationEndpoint("CloudAttack expected version", tool + "checkExpectedVersion", "1.1.0"));
        endpoints.add(new ValidationEndpoint("CloudAttack tool name", tool + "checkName", "csrf-cli"));
        return List.copyOf(endpoints);
    }

    private static String builderUrl(JenkinsRule j, String endpoint) {
        String base = j.jenkins
                .getDescriptorByType(CloudAttackBuilder.DescriptorImpl.class)
                .getDescriptorUrl();
        return base + (endpoint.isEmpty() ? "/" : "/" + endpoint);
    }

    private static String policyUrl(JenkinsRule j, String endpoint) {
        String base = j.jenkins
                .getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class)
                .getDescriptorUrl();
        return base + (endpoint.isEmpty() ? "/" : "/" + endpoint);
    }

    private static String toolUrl(JenkinsRule j, String endpoint) {
        String base = j.jenkins
                .getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class)
                .getDescriptorUrl();
        return base + (endpoint.isEmpty() ? "/" : "/" + endpoint);
    }

    private static WebRequest validationRequest(
            JenkinsRule j, ValidationEndpoint endpoint, HttpMethod method, String crumbField, String crumb)
            throws Exception {
        URL url = new URL(j.getURL(), endpoint.url());
        List<NameValuePair> parameters = new ArrayList<>();
        parameters.add(new NameValuePair("value", endpoint.value()));
        if (crumb != null) {
            parameters.add(new NameValuePair(crumbField, crumb));
        }
        WebRequest request = new WebRequest(url, method);
        request.setRequestParameters(parameters);
        return request;
    }

    private static void assertDropdown(JenkinsRule.WebClient web, JenkinsRule j, String path, String expected)
            throws Exception {
        Page response = web.getPage(new URL(j.getURL(), path));
        assertEquals(200, response.getWebResponse().getStatusCode());
        assertTrue(response.getWebResponse().getContentAsString().contains(expected), path + " includes " + expected);
    }

    private static void assertFormLabel(HtmlPage page, String label, String context) {
        String xpath = "//*[normalize-space(.)='" + label + "']";
        assertTrue(
                page.getFirstByXPath(xpath) != null || page.asNormalizedText().contains(label),
                context + " renders the " + label + " label");
    }

    private record ValidationEndpoint(String label, String url, String value) {}
}
