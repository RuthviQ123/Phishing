// static/script.js

document.addEventListener("DOMContentLoaded", function() {
    const scanForm = document.getElementById("scanForm");
    const scanButton = document.getElementById("scanButton");
    const loader = document.getElementById("loader");
    const themeToggle = document.getElementById("theme-toggle");
    const body = document.body;

    if (scanForm) {
        scanForm.addEventListener("submit", function() {
            // When the form is submitted (button is clicked):
            // 1. Hide the scan button
            scanButton.style.display = "none";
            // 2. Show the loader
            loader.style.display = "block";
        });
    }

    // --- Light/Dark Mode Toggle Functionality ---

    // Function to set the theme
    function setTheme(theme) {
    if (theme === 'light') {
        body.classList.add('light-mode');
        themeToggle.classList.add('light-mode');
    } else {
        body.classList.remove('light-mode');
        themeToggle.classList.remove('light-mode');
    }
}

    // Check for saved theme in localStorage
const savedTheme = localStorage.getItem('theme');
if (savedTheme) {
    setTheme(savedTheme);
} else {
    // Set a default theme (e.g., dark mode)
    setTheme('dark');
}


    // Toggle theme on button click
    themeToggle.addEventListener('click', function() {
    if (body.classList.contains('light-mode')) {
        setTheme('dark');
        localStorage.setItem('theme', 'dark');
    } else {
        setTheme('light');
        localStorage.setItem('theme', 'light');
    }
    });
});
