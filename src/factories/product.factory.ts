import { faker } from "@faker-js/faker";
import { CreateProductPayload } from "./user.factory";

/**
 * Cria varios produtos de uma vez
 */
export function createProductBatch(
  count: number,
  overrides: Partial<CreateProductPayload> = {},
): CreateProductPayload[] {
  return Array.from({ length: count }, () => ({
    nome: faker.commerce.productName(),
    preco: parseFloat(faker.commerce.price({ min: 10, max: 9999 })),
    descricao: faker.commerce.productDescription(),
    quantidade: faker.number.int({ min: 1, max: 100 }),
    ...overrides,
  }));
}

/**
 * Cria um payload com descricao gigante (pra testar boundary)
 */
export function createLargeDescriptionPayload(
  sizeInKB: number = 1024,
): CreateProductPayload {
  return {
    nome: faker.commerce.productName(),
    preco: parseFloat(faker.commerce.price({ min: 10, max: 9999 })),
    descricao: "X".repeat(sizeInKB * 1024),
    quantidade: faker.number.int({ min: 1, max: 100 }),
  };
}
