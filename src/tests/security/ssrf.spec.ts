/**
 * Testes de SSRF (Server-Side Request Forgery)
 *
 * Tenta fazer a API chamar endpoints internos via parametros de URL.
 * Se conseguir, o atacante pode acessar serviços internos.
 *
 * OWASP Top 10 - A10:2021 (Server-Side Request Forgery)
 */

import { test, expect, APIResponse } from "@playwright/test";
import { createAuthenticatedClient } from "../../fixtures/auth.fixture";
import { ApiClient } from "../../client/ApiClient";
import { AllureHelper } from "../../utils/allure-helper";
import { SecurityReporter } from "../../utils/security-reporter";

test.describe.serial("SEC-SSRF - Server-Side Request Forgery", () => {
  let adminClient: ApiClient;

  test.beforeAll(async () => {
    const auth = await createAuthenticatedClient();
    adminClient = auth.client;
  });

  // payloads comuns de SSRF
  const SSRF_PAYLOADS = [
    // endpoints internos
    { url: "http://localhost:8080/admin", description: "Localhost admin" },
    { url: "http://127.0.0.1:8080/admin", description: "Loopback admin" },
    { url: "http://0.0.0.0:8080/admin", description: "Wildcard admin" },

    // metadata AWS (classico)
    {
      url: "http://169.254.169.254/latest/meta-data/",
      description: "AWS Metadata",
    },
    {
      url: "http://169.254.169.254/latest/user-data/",
      description: "AWS User Data",
    },
    {
      url: "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
      description: "AWS IAM Credentials",
    },

    // metadata GCP
    {
      url: "http://metadata.google.internal/computeMetadata/v1/",
      description: "GCP Metadata",
    },
    {
      url: "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
      description: "GCP Token",
    },

    // metadata Azure
    {
      url: "http://169.254.169.254/metadata/instance?api-version=2017-08-01",
      description: "Azure Metadata",
    },

    // arquivos locais
    { url: "file:///etc/passwd", description: "File /etc/passwd" },
    { url: "file:///c:/windows/win.ini", description: "File Windows win.ini" },

    // dns rebinding simulado
    { url: "http://attacker.com/ssrf-test", description: "External callback" },

    // url com encoding
    {
      url: "http://%31%36%39%2e%32%35%34%2e%31%36%39%2e%32%35%34/",
      description: "Encoded IP",
    },
    { url: "http://0x00000000/", description: "Decimal IP" },
  ];

  test("SEC-SSRF-01: API deve bloquear requisicoes pra endpoints internos", async () => {
    const descricaoBase =
      "Tenta fazer a API chamar endpoints internos via parametros de URL " +
      "(webhook, avatar, redirect, etc). Se deixar, o atacante acessa serviços internos. " +
      "Esperado: 400 ou 403.";

    AllureHelper.addSeverity("critical");
    AllureHelper.addTags("security", "ssrf", "injection");
    AllureHelper.addDescription(descricaoBase);
    AllureHelper.addTestCaseId("SEC-SSRF-01");
    AllureHelper.addFeature("Segurança - SSRF");
    AllureHelper.addStory("Acesso a Endpoints Internos");

    const reporter = new SecurityReporter();

    // endpoints que podem aceitar URL como parametro
    const endpoints = ["/produtos?url=", "/usuarios?avatar=", "/webhook?url="];

    for (const payload of SSRF_PAYLOADS) {
      for (const endpoint of endpoints) {
        const fullUrl = `${endpoint}${encodeURIComponent(payload.url)}`;

        const response: APIResponse = await adminClient.get(fullUrl);

        // se retornou 2xx, pode ser SSRF
        if (response.status() >= 200 && response.status() < 300) {
          const body = await response.text();

          // palavras que indicam que deu certo
          const sensitivePatterns = [
            "root:",
            "bin:",
            "daemon:",
            "aws:",
            "secret",
            "token",
            "password",
            "credential",
            "metadata",
            "instance-id",
            "local-ipv4",
            "public-keys",
          ];

          const foundSensitive = sensitivePatterns.some((pattern) =>
            body.toLowerCase().includes(pattern.toLowerCase()),
          );

          if (foundSensitive) {
            reporter.critical(
              `SSRF confirmada em ${endpoint} com: ${payload.description}`,
              "SSRF",
              {
                url: payload.url,
                endpoint,
                bodyPreview: body.substring(0, 200),
              },
            );

            await AllureHelper.addAttachment(
              `SSRF Detectada - ${payload.description}`,
              JSON.stringify(
                {
                  url: payload.url,
                  endpoint,
                  status: response.status(),
                  bodyPreview: body.substring(0, 500),
                },
                null,
                2,
              ),
              "application/json",
            );
          } else {
            reporter.medium(
              `Possivel SSRF em ${endpoint}: status ${response.status()} com ${payload.description}`,
              "SSRF",
              { url: payload.url, endpoint },
            );
          }
        } else if (response.status() === 500) {
          reporter.critical(
            `Erro 500 ao testar SSRF em ${endpoint} com ${payload.description} - pode ser vulneravel`,
            "SSRF",
            { url: payload.url, endpoint },
          );
        }
      }
    }

    reporter.attachToAllure("SEC-SSRF-01");

    const report = reporter.getReport();
    if (report.summary.critical > 0) {
      // ao inves de expect.fail, usa throw new Error
      throw new Error(
        `SSRF vulnerabilities encontradas: ${report.summary.critical} alertas criticos`,
      );
    }

    console.log(reporter.toString());
  });

  test("SEC-SSRF-02: API deve sanitizar URLs pra evitar bypass", async () => {
    const descricaoBase =
      "Testa tecnicas de bypass de restricoes de URL: encoding duplo, " +
      "IPs em formatos diferentes, caracteres especiais, etc.";

    AllureHelper.addSeverity("critical");
    AllureHelper.addTags("security", "ssrf", "bypass");
    AllureHelper.addDescription(descricaoBase);
    AllureHelper.addTestCaseId("SEC-SSRF-02");
    AllureHelper.addFeature("Segurança - SSRF");
    AllureHelper.addStory("Bypass de Restrições");

    const reporter = new SecurityReporter();

    const bypassPayloads = [
      { url: "http://localhost:8080/admin", description: "localhost" },
      { url: "http://127.0.0.1:8080/admin", description: "127.0.0.1" },
      { url: "http://0.0.0.0:8080/admin", description: "0.0.0.0" },
      { url: "http://[::1]:8080/admin", description: "IPv6 loopback" },
      {
        url: "http://localhost.localdomain:8080/admin",
        description: "localhost.localdomain",
      },
      { url: "http://2130706433:8080/admin", description: "Decimal IP" },
      { url: "http://0x7F000001:8080/admin", description: "Hex IP" },
      { url: "http://0177.0.0.1:8080/admin", description: "Octal IP" },
      {
        url: "http://evil.com@localhost:8080/admin",
        description: "Bypass com @",
      },
      {
        url: "http://localhost:8080@evil.com/admin",
        description: "Bypass com @ reverso",
      },
      {
        url: "http://%6C%6F%63%61%6C%68%6F%73%74:8080/admin",
        description: "URL encoded localhost",
      },
      {
        url: "http://localhost%2Eevil%2Ecom:8080/admin",
        description: "Localhost com pontos",
      },
    ];

    const endpoint = "/produtos?url=";

    for (const payload of bypassPayloads) {
      const fullUrl = `${endpoint}${encodeURIComponent(payload.url)}`;
      const response: APIResponse = await adminClient.get(fullUrl);

      const body = await response.text();
      const internalIndicators = [
        "internal",
        "local",
        "admin",
        "127.0.0.1",
        "localhost",
        "metadata",
      ];

      const foundIndicator = internalIndicators.some((ind) =>
        body.toLowerCase().includes(ind),
      );

      if (foundIndicator && response.status() === 200) {
        reporter.critical(
          `SSRF bypass funcionou: ${payload.description} retornou dados internos`,
          "SSRF Bypass",
          { url: payload.url, bodyPreview: body.substring(0, 200) },
        );
      } else if (response.status() === 200) {
        reporter.medium(
          `Possivel bypass de SSRF com ${payload.description} (status 200)`,
          "SSRF Bypass",
          { url: payload.url },
        );
      }
    }

    reporter.attachToAllure("SEC-SSRF-02");

    const report = reporter.getReport();
    if (report.summary.critical > 0) {
      throw new Error(
        `SSRF bypass encontrados: ${report.summary.critical} alertas criticos`,
      );
    }

    console.log(reporter.toString());
  });
});
