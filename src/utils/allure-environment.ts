/**
 * Gera o arquivo environment.properties para o Allure
 *
 * Usei isso pq o Allure usa esse arquivo pra popular a aba "Environment"
 * no relatorio, mostrando informacoes do ambiente onde os testes rodaram.
 * Escolhi gerar esse arquivo no global-setup pra ter certeza que ele existe
 * antes de qualquer teste comecar.
 */

import * as fs from "fs";
import * as path from "path";
import * as playwrightPackage from "@playwright/test/package.json";

export function generateAllureEnvironment(): void {
  const resultsDir = process.env.ALLURE_RESULTS_DIR || "allure-results";

  // Garante que o diretorio existe antes de escrever o arquivo
  if (!fs.existsSync(resultsDir)) {
    fs.mkdirSync(resultsDir, { recursive: true });
  }

  // Escolhi incluir essas variaveis pq sao as mais uteis pra diagnosticar
  // problemas em execucoes diferentes (local vs CI, versoes do Node, etc)
  const environmentData = {
    "API Base URL": process.env.API_BASE_URL || "https://serverest.dev",
    "Node Version": process.version,
    Platform: process.platform,
    Architecture: process.arch,
    "Test Suite": "Security Testing",
    "Playwright Version": playwrightPackage.version || "unknown",
    CI: process.env.CI || "false",
    "GitHub Run ID": process.env.GITHUB_RUN_ID || "local",
    "GitHub Run Number": process.env.GITHUB_RUN_NUMBER || "local",
    "GitHub SHA": process.env.GITHUB_SHA || "local",
    "GitHub Ref": process.env.GITHUB_REF || "local",
    "Execution Date": new Date().toISOString(),
  };

  const content = Object.entries(environmentData)
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");

  const filePath = path.join(resultsDir, "environment.properties");
  fs.writeFileSync(filePath, content);
  console.log(`Environment file generated: ${filePath}`);
}

// Executa automaticamente se chamado diretamente (pra testes locais)
if (require.main === module) {
  generateAllureEnvironment();
}
