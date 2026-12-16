# ساخت اپ اندروید با Capacitor

ریشه پروژه دارای `package.json` و `capacitor.config.ts` است و پوشه `frontend` به‌عنوان webDir استفاده می‌شود.

1. Node.js LTS و Android Studio/SDK نصب کنید.
2. ابتدا پیام‌رسان را روی سرور دارای HTTPS مستقر کنید.
3. در `frontend/config.js` مقدار `window.WORMAKH_API_BASE` را به آدرس HTTPS همان سرور تنظیم کنید. این کار برای نسخه APK ضروری است؛ آدرس خالی فقط برای وب هم‌مبدأ است.
4. در ریشه پروژه اجرا کنید:
```bash
npm install
npx cap add android
npx cap sync android
npx cap open android
```
5. مجوز میکروفون و اینترنت از فایل `AndroidManifest.permissions.xml` را در Manifest اندروید ادغام کنید؛ سپس از Android Studio خروجی APK بسازید.

برای تماس صوتی، سرور باید HTTPS/WSS داشته باشد و ممکن است TURN server هم لازم شود.


نسخه ۲.۲ برای تماس تصویری به مجوز CAMERA و RECORD_AUDIO و برای اعلان‌های سیستم به POST_NOTIFICATIONS نیاز دارد؛ مجوزهای فایل `AndroidManifest.permissions.xml` را در مانیفست برنامه ادغام کنید. برای اعلان Push در حالت بسته بودن کامل برنامه، اتصال سرویس Push مانند Firebase هنوز باید جداگانه پیکربندی شود.
