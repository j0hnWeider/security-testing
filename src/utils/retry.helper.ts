/**
 * Helper de retry - tenta de novo se der erro
 *
 * Usa isso nos lugares onde vc ficava fazendo while com 503
 * Diminui a bagunça e deixa o codigo mais limpo
 */

export interface RetryOptions {
  maxRetries?: number; // quantas vezes tenta (padrao: 3)
  initialDelay?: number; // tempo de espera inicial em ms (padrao: 1000)
  backoffFactor?: number; // multiplica o delay a cada tentativa (padrao: 2)
  retryableStatuses?: number[]; // status HTTP que fazem retentar
  retryableErrors?: string[]; // substring de erro que fazem retentar
}

/**
 * Executa uma função e tenta de novo se der erro
 *
 * Exemplo:
 * const produto = await withRetry(
 *   () => adminClient.post("/produtos", payload),
 *   { maxRetries: 3 }
 * );
 */
export async function withRetry<T>(
  fn: () => Promise<T>,
  options: RetryOptions = {},
): Promise<T> {
  const {
    maxRetries = 3,
    initialDelay = 1000,
    backoffFactor = 2,
    retryableStatuses = [503, 429, 500, 502, 504],
    retryableErrors = ["ECONNREFUSED", "ETIMEDOUT", "Service Unavailable"],
  } = options;

  let lastError: Error | null = null;
  let delay = initialDelay;

  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      return await fn();
    } catch (error: unknown) {
      const err = error as Error;
      lastError = err;

      // ve se merece outra chance
      const shouldRetry = shouldRetryError(
        err,
        retryableStatuses,
        retryableErrors,
      );

      if (!shouldRetry || attempt === maxRetries) {
        throw err;
      }

      console.warn(
        `[RETRY] Tentativa ${attempt}/${maxRetries} falhou. Esperando ${delay}ms...`,
      );
      console.warn(`[RETRY] Erro: ${err.message}`);

      await sleep(delay);
      delay *= backoffFactor;
    }
  }

  // nunca chega aqui, mas o TS pede
  throw lastError || new Error("withRetry: falha desconhecida");
}

/**
 * Verifica se o erro merece tentar de novo
 */
function shouldRetryError(
  error: Error,
  retryableStatuses: number[],
  retryableErrors: string[],
): boolean {
  const message = error.message || "";

  // procura por status code na mensagem (ex: "503 Service Unavailable")
  const statusMatch = message.match(/(\d{3})/);
  if (statusMatch) {
    const status = parseInt(statusMatch[1], 10);
    if (retryableStatuses.includes(status)) {
      return true;
    }
  }

  // procura por palavras-chave de erro
  for (const pattern of retryableErrors) {
    if (message.includes(pattern)) {
      return true;
    }
  }

  return false;
}

/**
 * Sleep - pausa a execução
 */
export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Versão com timeout - se demorar demais, cancela
 */
export async function withTimeout<T>(
  fn: () => Promise<T>,
  timeoutMs: number = 30000,
  errorMessage: string = "Operação excedeu o tempo limite",
): Promise<T> {
  return Promise.race([
    fn(),
    new Promise<T>((_, reject) =>
      setTimeout(() => reject(new Error(errorMessage)), timeoutMs),
    ),
  ]);
}

/**
 * Retry + timeout juntos
 */
export async function withRetryAndTimeout<T>(
  fn: () => Promise<T>,
  options: RetryOptions & { timeoutMs?: number } = {},
): Promise<T> {
  const { timeoutMs = 30000, ...retryOptions } = options;

  return withRetry(() => withTimeout(fn, timeoutMs), retryOptions);
}
