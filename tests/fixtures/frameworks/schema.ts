import { pgTable, text, serial } from "drizzle-orm/pg-core";
export const students = pgTable("students", {
  id: serial("id").primaryKey(),
  fullName: text("full_name"),
  dateOfBirth: text("dob"),
  guardianPhone: text("guardian_phone"),
});
