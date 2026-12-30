# Tool gateway: Roman Urdu guide

**Yeh kya hai?** AI agent jab koi tool chalata hai (email bhejna, refund dena, file delete karna), to yeh gateway beech mein khara ho kar har call jaanchta hai, jaise daftar ke darwaze par guard har aane wale ka card dekhta hai.

**Har call par kya jaancha jata hai:**

1. Tool register hai ya nahi.
2. Agent (aur us ko kaam dene wale har agent) ke paas is kaam ki zinda ijazat (grant) hai ya nahi.
3. Arguments qawaid ke mutabiq hain (jaise currency sirf GBP, order number ka format).
4. Raqam ki had: ek call mein kitna, aur ek din mein kitna.
5. Bahar jane wala data: koi secret, card number, ya ghair-ijazat domain ka email ya link to nahi.
6. Rate limit: ek minute mein kitni calls.
7. Bahar jane wale kaam (bhejna, pay karna, delete) insaan ki manzoori tak ruke rehte hain.

Har faisla audit log mein likha jata hai, aur log mein email, phone, NI number aur CNIC chhupa diye jate hain. Log ki har line pichhli line ke hash se judi hai, is liye koi chhed-chhaad ho to pakri jati hai (`toolgate verify`).

**Shuru kaise karein:** `examples/policy.yaml` ko apne agent ke hisaab se badlein, `toolgate check-policy` se jaanchein, phir apne code mein `load_policy` se gateway banayein.

**Nigrani:** `toolgate report`, `toolgate dashboard` aur `toolgate alerts` audit log se report, page aur alert banate hain.
