/**
 * Factories pra criar dados de teste realistas com Faker
 *
 * Ao invés de ficar repetindo Date.now() + randomString,
 * usa isso aqui. Dados mais reais e codigo mais limpo.
 */

import { faker } from "@faker-js/faker";

export interface CreateUserPayload {
  nome: string;
  email: string;
  password: string;
  administrador: "true" | "false";
}

export interface CreateProductPayload {
  nome: string;
  preco: number;
  descricao: string;
  quantidade: number;
}

export interface LoginPayload {
  email: string;
  password: string;
}

/**
 * Cria um payload de usuario
 *
 * @param overrides - da pra sobrescrever campos especificos
 * @param isAdmin - true se for admin, false se for comum
 */
export function createUserPayload(
  overrides: Partial<CreateUserPayload> = {},
  isAdmin: boolean = false,
): CreateUserPayload {
  const firstName = faker.person.firstName();
  const lastName = faker.person.lastName();

  return {
    nome: faker.person.fullName({ firstName, lastName }),
    email: faker.internet.email({ firstName, lastName }).toLowerCase(),
    password: faker.internet.password({ length: 12, memorable: true }),
    administrador: isAdmin ? "true" : "false",
    ...overrides,
  };
}

/**
 * Cria um payload de produto
 */
export function createProductPayload(
  overrides: Partial<CreateProductPayload> = {},
): CreateProductPayload {
  return {
    nome: faker.commerce.productName(),
    preco: parseFloat(faker.commerce.price({ min: 10, max: 9999 })),
    descricao: faker.commerce.productDescription(),
    quantidade: faker.number.int({ min: 1, max: 100 }),
    ...overrides,
  };
}

/**
 * Cria credenciais de login
 */
export function createLoginPayload(
  email?: string,
  password?: string,
): LoginPayload {
  return {
    email: email || faker.internet.email().toLowerCase(),
    password: password || faker.internet.password({ length: 12 }),
  };
}

/**
 * Gera um email unico pra nao dar conflito
 */
export function uniqueEmail(): string {
  const timestamp = Date.now();
  const random = faker.string.alphanumeric(6);
  return `test_${timestamp}_${random}@qa.example.com`;
}

/**
 * Gera um nome unico
 */
export function uniqueName(): string {
  return `${faker.person.firstName()} ${faker.person.lastName()} ${faker.string.alphanumeric(4)}`;
}
