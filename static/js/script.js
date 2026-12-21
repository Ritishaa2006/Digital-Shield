document.addEventListener("DOMContentLoaded", function () {

    // PASSWORD VISIBILITY

    const toggleButtons = document.querySelectorAll(".toggle-password");

    toggleButtons.forEach(button => {

        button.addEventListener("click", function () {

            const targetId = this.dataset.target;

            const passwordInput = document.getElementById(targetId);

            if (passwordInput.type === "password") {

                passwordInput.type = "text";

                this.textContent = "Hide";

            } else {

                passwordInput.type = "password";

                this.textContent = "Show";

            }

        });

    });

    // AUTO DISMISS FLASH MESSAGES

    const messages = document.querySelectorAll(".flash");

    messages.forEach(message => {

        setTimeout(() => {

            message.style.opacity = "0";

            setTimeout(() => message.remove(), 500);

        }, 4000);

    });

});