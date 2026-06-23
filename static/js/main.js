document.addEventListener('DOMContentLoaded', () => {
    // 1. Dark Mode / Light Mode Toggle
    const themeToggleBtn = document.getElementById('themeToggle');
    if (themeToggleBtn) {
        // Load initial theme
        const savedTheme = localStorage.getItem('theme') || 'light';
        document.documentElement.setAttribute('data-theme', savedTheme);

        themeToggleBtn.addEventListener('click', () => {
            const currentTheme = document.documentElement.getAttribute('data-theme');
            const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
            document.documentElement.setAttribute('data-theme', newTheme);
            localStorage.setItem('theme', newTheme);
        });
    }

    // 2. Mobile Responsive Menu Toggle
    const menuToggle = document.getElementById('menuToggle');
    const navLinks = document.getElementById('navLinks');
    if (menuToggle && navLinks) {
        menuToggle.addEventListener('click', () => {
            navLinks.classList.toggle('active');
        });
    }

    // 3. Alert Close Event Handler
    document.querySelectorAll('.alert-close').forEach(button => {
        button.addEventListener('click', (e) => {
            const alert = e.target.closest('.alert');
            if (alert) {
                alert.style.opacity = '0';
                setTimeout(() => alert.remove(), 250);
            }
        });
    });

    // 4. Password Strength Meter & Real-time Validation for Register Form
    const registerForm = document.getElementById('registerForm');
    const passwordInput = document.getElementById('password');
    const confirmPasswordInput = document.getElementById('confirm_password');
    const strengthBar = document.getElementById('strengthBar');
    const strengthText = document.getElementById('strengthText');
    const usernameInput = document.getElementById('username');
    const emailInput = document.getElementById('email');

    if (passwordInput) {
        passwordInput.addEventListener('input', () => {
            const val = passwordInput.value;
            let score = 0;
            
            if (val.length >= 8) score++;
            if (/[A-Z]/.test(val)) score++;
            if (/[a-z]/.test(val)) score++;
            if (/[0-9]/.test(val)) score++;
            if (/[^A-Za-z0-9]/.test(val)) score++;

            // Map score to UI styles
            let width = '0%';
            let color = 'var(--text-muted)';
            let label = 'Too Short';

            if (val.length > 0) {
                if (val.length < 8) {
                    width = '20%';
                    color = 'var(--color-danger)';
                    label = 'Too Short';
                } else {
                    switch (score) {
                        case 1:
                        case 2:
                            width = '40%';
                            color = 'var(--color-danger)';
                            label = 'Weak';
                            break;
                        case 3:
                            width = '60%';
                            color = 'var(--color-warning)';
                            label = 'Medium';
                            break;
                        case 4:
                            width = '80%';
                            color = 'var(--color-primary)';
                            label = 'Strong';
                            break;
                        case 5:
                            width = '100%';
                            color = 'var(--color-success)';
                            label = 'Very Strong';
                            break;
                    }
                }
            }

            if (strengthBar) {
                strengthBar.style.width = width;
                strengthBar.style.backgroundColor = color;
            }
            if (strengthText) {
                strengthText.innerText = label;
                strengthText.style.color = color;
            }
        });
    }

    // 5. Frontend Client-side Form Validation
    const validateEmail = (email) => {
        const re = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
        return re.test(String(email).toLowerCase());
    };

    const validateUsername = (username) => {
        const re = /^[a-zA-Z0-9_]{3,20}$/;
        return re.test(username);
    };

    const showInputError = (input, message) => {
        input.classList.add('is-invalid');
        const feedback = input.nextElementSibling;
        if (feedback && feedback.classList.contains('invalid-feedback')) {
            feedback.innerText = message;
        }
    };

    const clearInputError = (input) => {
        input.classList.remove('is-invalid');
    };

    // Attach listeners for dynamic feedback
    if (usernameInput) {
        usernameInput.addEventListener('blur', () => {
            if (!validateUsername(usernameInput.value)) {
                showInputError(usernameInput, 'Username must be 3-20 characters and alphanumeric (or underscores).');
            } else {
                clearInputError(usernameInput);
            }
        });
    }

    if (emailInput) {
        emailInput.addEventListener('blur', () => {
            if (!validateEmail(emailInput.value)) {
                showInputError(emailInput, 'Please enter a valid email address.');
            } else {
                clearInputError(emailInput);
            }
        });
    }

    if (registerForm) {
        registerForm.addEventListener('submit', (e) => {
            let isValid = true;

            // Username Check
            if (!validateUsername(usernameInput.value)) {
                showInputError(usernameInput, 'Username must be 3-20 characters and alphanumeric.');
                isValid = false;
            } else {
                clearInputError(usernameInput);
            }

            // Email Check
            if (!validateEmail(emailInput.value)) {
                showInputError(emailInput, 'Please enter a valid email address.');
                isValid = false;
            } else {
                clearInputError(emailInput);
            }

            // Password Check
            if (passwordInput.value.length < 8) {
                showInputError(passwordInput, 'Password must be at least 8 characters long.');
                isValid = false;
            } else {
                clearInputError(passwordInput);
            }

            // Confirm Password Check
            if (passwordInput.value !== confirmPasswordInput.value) {
                showInputError(confirmPasswordInput, 'Passwords do not match.');
                isValid = false;
            } else {
                clearInputError(confirmPasswordInput);
            }

            if (!isValid) {
                e.preventDefault(); // Stop submission if invalid
            }
        });
    }

    // 6. Copy Secret Key to Clipboard (TOTP Setup page)
    const copyBtn = document.getElementById('copyBtn');
    if (copyBtn) {
        copyBtn.addEventListener('click', () => {
            const secretTextElement = document.getElementById('secretKeyText');
            if (secretTextElement) {
                const text = secretTextElement.innerText;
                navigator.clipboard.writeText(text).then(() => {
                    const originalHTML = copyBtn.innerHTML;
                    // Provide temporary visual feedback
                    copyBtn.innerHTML = `<svg viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg>`;
                    copyBtn.style.color = 'var(--color-success)';
                    
                    setTimeout(() => {
                        copyBtn.innerHTML = originalHTML;
                        copyBtn.style.color = '';
                    }, 2000);
                }).catch(err => {
                    console.error('Failed to copy text: ', err);
                });
            }
        });
    }
});
