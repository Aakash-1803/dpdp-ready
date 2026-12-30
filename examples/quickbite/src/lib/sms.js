import twilio from "twilio";
const client = twilio(process.env.TWILIO_SID, process.env.TWILIO_TOKEN);
export const sendOtp = (phone, otp) =>
  client.messages.create({ to: `+91${phone}`, from: process.env.TWILIO_FROM, body: `QuickBite OTP: ${otp}` });
