"use strict";

document.addEventListener("DOMContentLoaded", function() {
    var goBackBtn = document.getElementById("go-back-btn");
    if (goBackBtn) {
        goBackBtn.addEventListener("click", function() {
            history.back();
        });
    }
    
    if (window.ThemeManager) {
        window.ThemeManager.updateUI();
    }
});
