# بسته‌بندی ویندوز با Electron

Electron پوسته دسکتاپ را اجرا می‌کند و `desktop/main.js` بک‌اند محلی را از مسیر `backend/.venv` بالا می‌آورد.

1. Python 3.11+ و Node.js LTS نصب کنید.
2. یک‌بار در ریشه پروژه محیط و وابستگی‌های پایتون را بسازید:
```powershell
py -3 -m venv backend/.venv
backend/.venv/Scripts/python.exe -m pip install -r backend/requirements.txt
```
3. در پوشه `desktop` اجرا کنید: `npm install` و سپس `npm start`.

برای مرورگر به‌جای Electron، فقط فایل `run_windows.bat` را اجرا کنید. فایل EXE نصبی از پیش کامپایل‌شده داخل ZIP نیست؛ برای ساخت installer باید electron-builder و فرایند بسته‌بندی نهایی اضافه شود.
