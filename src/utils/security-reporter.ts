/**
 * SecurityReporter - acumula os alertas em um lugar só
 *
 * Ao invés de ter arrays de alertas espalhados pelos testes,
 * usa isso aqui. No final do teste, anexa tudo no Allure de uma vez.
 *
 * Exemplo de uso:
 * const reporter = new SecurityReporter();
 * reporter.critical("Achou XSS!", "XSS", { payload: "<script>" });
 * reporter.attachToAllure("SEC-XSS-01");
 */

import { AllureHelper } from "./allure-helper";

export interface SecurityAlert {
  level: "critical" | "high" | "medium" | "low" | "info";
  message: string;
  category?: string;
  evidence?: string | Record<string, unknown>;
  timestamp?: Date;
}

export interface SecurityReport {
  alerts: SecurityAlert[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total: number;
  };
  hasVulnerabilities: boolean;
  generatedAt: Date;
}

export class SecurityReporter {
  private alerts: SecurityAlert[] = [];

  addAlert(
    level: SecurityAlert["level"],
    message: string,
    category?: string,
    evidence?: string | Record<string, unknown>,
  ): this {
    this.alerts.push({
      level,
      message,
      category,
      evidence,
      timestamp: new Date(),
    });

    // mostra no console pra debug
    const prefix = level.toUpperCase();
    console.log(`[${prefix}] ${message}`);

    return this;
  }

  // atalhos pra cada nivel
  critical(
    message: string,
    category?: string,
    evidence?: string | Record<string, unknown>,
  ): this {
    return this.addAlert("critical", message, category, evidence);
  }

  high(
    message: string,
    category?: string,
    evidence?: string | Record<string, unknown>,
  ): this {
    return this.addAlert("high", message, category, evidence);
  }

  medium(
    message: string,
    category?: string,
    evidence?: string | Record<string, unknown>,
  ): this {
    return this.addAlert("medium", message, category, evidence);
  }

  low(
    message: string,
    category?: string,
    evidence?: string | Record<string, unknown>,
  ): this {
    return this.addAlert("low", message, category, evidence);
  }

  info(
    message: string,
    category?: string,
    evidence?: string | Record<string, unknown>,
  ): this {
    return this.addAlert("info", message, category, evidence);
  }

  addAlerts(alerts: SecurityAlert[]): this {
    this.alerts.push(...alerts);
    return this;
  }

  getReport(): SecurityReport {
    const summary = {
      critical: this.alerts.filter((a) => a.level === "critical").length,
      high: this.alerts.filter((a) => a.level === "high").length,
      medium: this.alerts.filter((a) => a.level === "medium").length,
      low: this.alerts.filter((a) => a.level === "low").length,
      info: this.alerts.filter((a) => a.level === "info").length,
      total: this.alerts.length,
    };

    return {
      alerts: this.alerts,
      summary,
      hasVulnerabilities: summary.critical > 0 || summary.high > 0,
      generatedAt: new Date(),
    };
  }

  /**
   * Joga tudo no Allure
   */
  attachToAllure(testCaseId?: string): void {
    const report = this.getReport();

    // relatório completo em JSON
    AllureHelper.addAttachment(
      "Security Report",
      JSON.stringify(report, null, 2),
      "application/json",
    );

    // resumo bonitinho
    const summaryText = [
      "═".repeat(50),
      "Security Report Summary",
      "═".repeat(50),
      `   Critical: ${report.summary.critical}`,
      `   High:     ${report.summary.high}`,
      `   Medium:   ${report.summary.medium}`,
      `   Low:      ${report.summary.low}`,
      `  ℹ Info:     ${report.summary.info}`,
      "─".repeat(50),
      `  Total:       ${report.summary.total}`,
      `  Vulnerable:  ${report.hasVulnerabilities ? "SIM" : "NÃO"}`,
      "═".repeat(50),
    ].join("\n");

    AllureHelper.addAttachment(
      "Security Report Summary",
      summaryText,
      "text/plain",
    );

    // se tem vulnerabilidade, destaca
    if (report.hasVulnerabilities) {
      const criticalAlerts = report.alerts.filter(
        (a) => a.level === "critical",
      );
      const highAlerts = report.alerts.filter((a) => a.level === "high");

      const details = [
        ...criticalAlerts.map((a) => `  ${a.message}`),
        ...highAlerts.map((a) => `  ${a.message}`),
      ].join("\n");

      AllureHelper.addAttachment(
        "VULNERABILIDADES ENCONTRADAS",
        `Foram encontradas ${criticalAlerts.length + highAlerts.length} vulnerabilidades:\n\n${details}`,
        "text/plain",
      );
    }

    // parametros pro Allure poder filtrar
    AllureHelper.addParameter("Total Alerts", String(report.summary.total));
    AllureHelper.addParameter(
      "Critical Alerts",
      String(report.summary.critical),
    );
    AllureHelper.addParameter(
      "Has Vulnerabilities",
      report.hasVulnerabilities ? "Yes" : "No",
    );
  }

  clear(): void {
    this.alerts = [];
  }

  hasAlerts(level?: SecurityAlert["level"]): boolean {
    if (level) {
      return this.alerts.some((a) => a.level === level);
    }
    return this.alerts.length > 0;
  }

  getAlertsByLevel(level: SecurityAlert["level"]): SecurityAlert[] {
    return this.alerts.filter((a) => a.level === level);
  }

  toString(): string {
    const report = this.getReport();
    const lines = ["═".repeat(50), "Security Report", "═".repeat(50)];

    for (const alert of report.alerts) {
      const prefix = alert.level.toUpperCase().padEnd(8);
      const category = alert.category ? `[${alert.category}] ` : "";
      const evidence = alert.evidence
        ? `\n   Evidence: ${typeof alert.evidence === "string" ? alert.evidence : JSON.stringify(alert.evidence)}`
        : "";
      lines.push(`${prefix} ${category}${alert.message}${evidence}`);
    }

    lines.push("─".repeat(50));
    lines.push(`Total: ${report.summary.total} alertas`);
    lines.push(
      `Vulnerable: ${report.hasVulnerabilities ? "⚠️ SIM" : "✅ NÃO"}`,
    );
    lines.push("═".repeat(50));

    return lines.join("\n");
  }
}

export function createSecurityReporter(): SecurityReporter {
  return new SecurityReporter();
}

export function reportSecurity(
  callback: (reporter: SecurityReporter) => void,
  testCaseId?: string,
): SecurityReport {
  const reporter = new SecurityReporter();
  callback(reporter);
  reporter.attachToAllure(testCaseId);
  return reporter.getReport();
}
