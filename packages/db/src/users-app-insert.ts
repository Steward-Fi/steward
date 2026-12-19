import { getTableColumns } from "drizzle-orm";
import { boolean, jsonb, pgTable, text, timestamp, uuid, varchar } from "drizzle-orm/pg-core";
import type { getDb } from "./client";
import { users } from "./schema-auth";

// Drizzle names omitted columns with DEFAULT, which still requires INSERT privilege.
// Keep this write projection out of the migration schema and RLS inventory.
export const appInsertableUsers = pgTable("users", {
  id: uuid("id").defaultRandom().primaryKey(),
  email: varchar("email", { length: 255 }).unique(),
  emailVerified: boolean("email_verified").default(false),
  name: varchar("name", { length: 255 }),
  image: text("image"),
  walletAddress: varchar("wallet_address", { length: 128 }),
  walletChain: varchar("wallet_chain", { length: 16 }).default("ethereum"),
  stewardWalletId: varchar("steward_wallet_id", { length: 64 }),
  customMetadata: jsonb("custom_metadata").$type<Record<string, unknown>>().notNull().default({}),
  isGuest: boolean("is_guest").notNull().default(false),
  guestExpiresAt: timestamp("guest_expires_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

type AppUserValues = typeof appInsertableUsers.$inferInsert & {
  deactivatedAt?: never;
  tokensRevokedBefore?: never;
};

export function insertAppUser(
  db: Pick<ReturnType<typeof getDb>, "insert">,
  values: AppUserValues,
  opts?: { onConflictEmail?: boolean },
) {
  const query = db.insert(appInsertableUsers).values(values);
  if (opts?.onConflictEmail) query.onConflictDoNothing({ target: appInsertableUsers.email });
  return query.returning(getTableColumns(users));
}
