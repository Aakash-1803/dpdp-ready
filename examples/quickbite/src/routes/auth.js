import express from "express";
import { prisma } from "../lib/db.js";
import { sendOtp } from "../lib/sms.js";

const router = express.Router();

router.post("/signup", async (req, res) => {
  const { fullName, phone, email, password } = req.body;
  const user = await prisma.user.create({ data: { fullName, phone, email, password } });
  console.log("new signup", phone, email);
  res.json({ id: user.id });
});

router.post("/otp", async (req, res) => {
  const otp = Math.floor(100000 + Math.random() * 900000);
  await sendOtp(req.body.phone, otp);
  console.log(`OTP ${otp} sent to ${req.body.phone}`);
  res.json({ ok: true });
});

router.delete("/account", async (req, res) => {
  // "delete" = hide the account
  await prisma.user.update({ where: { id: req.user.id }, data: { deletedAt: new Date() } });
  res.json({ ok: true });
});

export default router;
