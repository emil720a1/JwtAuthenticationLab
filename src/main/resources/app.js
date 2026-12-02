const form = document.getElementById('login-form');
const tokenField = document.getElementById('token');
const loginResult = document.getElementById('login-result');
const accessResult = document.getElementById('access-result');

form.addEventListener('submit', async (event) => {
    event.preventDefault();
    tokenField.value = '';
    accessResult.textContent = '';

    try {
        const body = new URLSearchParams(new FormData(form));
        const response = await fetch('/login', { method: 'POST', body });
        const text = await response.text();
        if (!response.ok) {
            loginResult.textContent = text;
            return;
        }
        tokenField.value = text;
        document.getElementById('password').value = '';
        loginResult.textContent = 'Вхід успішний. Сервер видав токен на 2 хвилини.';
    } catch (error) {
        loginResult.textContent = 'Не вдалося зв’язатися з сервером.';
    }
});

document.getElementById('access-button').addEventListener('click', async () => {
    if (!tokenField.value) {
        accessResult.textContent = 'Спочатку увійдіть, щоб отримати токен.';
        return;
    }
    try {
        const response = await fetch('/protected', {
            headers: { Authorization: `Bearer ${tokenField.value}` }
        });
        accessResult.textContent = await response.text();
    } catch (error) {
        accessResult.textContent = 'Не вдалося зв’язатися з сервером.';
    }
});
