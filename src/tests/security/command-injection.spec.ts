/**
 * Testes de Injeção de Comandos (OS Command Injection)
 *
 * Tenta executar comandos do sistema via parametros como filename, download, etc.
 * Se conseguir, o atacante toma controle do servidor.
 *
 * OWASP Top 10 - A03:2021 (Injection)
 */

import { test, expect, APIResponse } from "@playwright/test";
import { createAuthenticatedClient } from "../../fixtures/auth.fixture";
import { ApiClient } from "../../client/ApiClient";
import { AllureHelper } from "../../utils/allure-helper";
import { SecurityReporter } from "../../utils/security-reporter";

test.describe.serial("SEC-CMD - Injeção de Comandos", () => {
  let adminClient: ApiClient;

  test.beforeAll(async () => {
    const auth = await createAuthenticatedClient();
    adminClient = auth.client;
  });

  const COMMAND_PAYLOADS = [
    // Linux/Unix
    { cmd: "; ls -la", description: "Linux: ls -la" },
    { cmd: "; whoami", description: "Linux: whoami" },
    { cmd: "; cat /etc/passwd", description: "Linux: cat passwd" },
    { cmd: "| id", description: "Linux: id" },
    { cmd: "|| whoami", description: "Linux: whoami (OR)" },
    { cmd: "& whoami", description: "Linux: whoami (background)" },
    { cmd: "$(whoami)", description: "Linux: command substitution" },
    { cmd: "`whoami`", description: "Linux: command substitution (backticks)" },

    // Windows
    { cmd: "& dir", description: "Windows: dir" },
    { cmd: "| whoami", description: "Windows: whoami" },
    { cmd: "& echo %USERNAME%", description: "Windows: echo username" },
    { cmd: "& type C:\\Windows\\win.ini", description: "Windows: win.ini" },

    // bypass
    { cmd: "whoami #", description: "Comment bypass" },
    { cmd: 'whoami && echo "test"', description: "AND command" },
    { cmd: 'whoami || echo "test"', description: "OR command" },
  ];

  test("SEC-CMD-01: API deve bloquear injecao de comandos", async () => {
    const descricaoBase =
      "Testa se a API permite executar comandos do sistema via parametros " +
      "como filename, download, export, etc. Esperado: 400 Bad Request.";

    AllureHelper.addSeverity("critical");
    AllureHelper.addTags("security", "command-injection", "injection");
    AllureHelper.addDescription(descricaoBase);
    AllureHelper.addTestCaseId("SEC-CMD-01");
    AllureHelper.addFeature("Segurança - Injeção de Comandos");
    AllureHelper.addStory("OS Command Injection");

    const reporter = new SecurityReporter();

    // endpoints que podem ser vulneraveis a command injection
    const endpoints = [
      "/produtos?filename=",
      "/usuarios?export=",
      "/download?file=",
      "/logs?file=",
    ];

    // sinais de que o comando foi executado
    const successIndicators = [
      "root:",
      "bin:",
      "daemon:",
      "USERNAME=",
      "uid=",
      "gid=",
      "groups=",
      "C:\\Windows",
      "/etc/passwd",
      "total",
      "drwx",
      "-rw-",
    ];

    for (const endpoint of endpoints) {
      for (const payload of COMMAND_PAYLOADS) {
        const fullUrl = `${endpoint}${encodeURIComponent(payload.cmd)}`;

        const response: APIResponse = await adminClient.get(fullUrl);

        if (response.status() >= 200 && response.status() < 300) {
          const body = await response.text();

          const foundIndicator = successIndicators.some((ind) =>
            body.toLowerCase().includes(ind.toLowerCase()),
          );

          if (foundIndicator) {
            reporter.critical(
              `Command Injection confirmada em ${endpoint} com: ${payload.description}`,
              "Command Injection",
              {
                cmd: payload.cmd,
                endpoint,
                bodyPreview: body.substring(0, 200),
              },
            );

            await AllureHelper.addAttachment(
              `Command Injection Detectada - ${payload.description}`,
              JSON.stringify(
                {
                  cmd: payload.cmd,
                  endpoint,
                  status: response.status(),
                  bodyPreview: body.substring(0, 500),
                },
                null,
                2,
              ),
              "application/json",
            );
          } else if (response.status() === 200) {
            reporter.medium(
              `Possivel Command Injection em ${endpoint}: status 200 com ${payload.description}`,
              "Command Injection",
              { cmd: payload.cmd, endpoint },
            );
          }
        } else if (response.status() === 500) {
          reporter.critical(
            `Erro 500 ao testar Command Injection em ${endpoint} com ${payload.description}`,
            "Command Injection",
            { cmd: payload.cmd, endpoint },
          );
        }
      }
    }

    reporter.attachToAllure("SEC-CMD-01");

    const report = reporter.getReport();
    if (report.summary.critical > 0) {
      throw new Error(
        `Command Injection encontradas: ${report.summary.critical} alertas criticos`,
      );
    }

    console.log(reporter.toString());
  });

  test("SEC-CMD-02: API deve sanitizar caracteres especiais", async () => {
    const descricaoBase =
      "Testa caracteres especiais que podem ser usados pra injecao: ;, |, &, $, `, etc.";

    AllureHelper.addSeverity("critical");
    AllureHelper.addTags("security", "command-injection", "sanitization");
    AllureHelper.addDescription(descricaoBase);
    AllureHelper.addTestCaseId("SEC-CMD-02");
    AllureHelper.addFeature("Segurança - Injeção de Comandos");
    AllureHelper.addStory("Sanitização de Caracteres");

    const reporter = new SecurityReporter();

    const dangerousChars = [
      { char: ";", description: "Semicolon" },
      { char: "|", description: "Pipe" },
      { char: "&", description: "Ampersand" },
      { char: "$", description: "Dollar sign" },
      { char: "`", description: "Backtick" },
      { char: ">", description: "Redirect" },
      { char: "<", description: "Input redirect" },
      { char: "(", description: "Open paren" },
      { char: ")", description: "Close paren" },
      { char: "{", description: "Open brace" },
      { char: "}", description: "Close brace" },
      { char: "\n", description: "Newline" },
      { char: "\r", description: "Carriage return" },
    ];

    const endpoint = "/produtos?nome=";

    for (const char of dangerousChars) {
      const payload = `test${char.char}whoami`;
      const fullUrl = `${endpoint}${encodeURIComponent(payload)}`;

      const response: APIResponse = await adminClient.get(fullUrl);

      // se retornou 200 com o comando executado, é problema
      if (response.status() === 200) {
        const body = await response.text();
        if (
          body.includes("whoami") ||
          body.includes("root") ||
          body.includes("USER")
        ) {
          reporter.critical(
            `Caractere perigoso nao sanitizado: ${char.description} (${char.char})`,
            "Command Injection - Sanitization",
            { char: char.char, payload, response: body.substring(0, 100) },
          );
        } else {
          reporter.low(
            `Caractere ${char.description} (${char.char}) retornou 200, mas sem execucao aparente`,
            "Command Injection - Sanitization",
            { char: char.char },
          );
        }
      } else if (response.status() === 500) {
        reporter.medium(
          `Caractere ${char.description} (${char.char}) causou erro 500`,
          "Command Injection - Sanitization",
          { char: char.char },
        );
      }
    }

    reporter.attachToAllure("SEC-CMD-02");

    const report = reporter.getReport();
    if (report.summary.critical > 0) {
      throw new Error(
        `Caracteres perigosos nao sanitizados: ${report.summary.critical} alertas criticos`,
      );
    }

    console.log(reporter.toString());
  });
});
