/**
 * Global Setup do Playwright
 *
 * Usei isso pra executar codigo UMA VEZ antes de todos os testes.
 * Escolhi essa abordagem pq o Playwright nao tem um jeito nativo de
 * gerar o environment.properties, entao crio aqui antes dos testes comecarem.
 */

import { FullConfig } from "@playwright/test";
import { generateAllureEnvironment } from "./allure-environment";

async function globalSetup(_config: FullConfig) {
  console.log("Running global setup...");

  // Gera o environment.properties pro Allure
  generateAllureEnvironment();

  console.log("Global setup completed.");
}

export default globalSetup;
