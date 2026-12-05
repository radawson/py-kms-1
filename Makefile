# py-kms Development Makefile
#
# CSS Build Requirements:
#   - Tailwind CSS standalone CLI (downloaded to py-kms/static/tailwindcss)
#   - No Node.js required at runtime
#
# Usage:
#   make css        - Build minified CSS for production
#   make css-watch  - Watch mode for development
#   make css-dev    - Build unminified CSS for debugging
#   make clean-css  - Remove generated CSS
#   make test       - Run tests
#   make lint       - Run linter

STATIC_DIR := py-kms/static
TAILWIND := $(STATIC_DIR)/tailwindcss
CSS_INPUT := $(STATIC_DIR)/src/input.css
CSS_OUTPUT := $(STATIC_DIR)/css/app.css
TAILWIND_CONFIG := $(STATIC_DIR)/tailwind.config.js

.PHONY: all css css-watch css-dev clean-css test lint help download-tailwind

all: css

# Download Tailwind CLI if not present
download-tailwind:
	@if [ ! -f "$(TAILWIND)" ]; then \
		echo "Downloading Tailwind CSS standalone CLI..."; \
		curl -sL "https://github.com/tailwindlabs/tailwindcss/releases/download/v3.4.17/tailwindcss-linux-x64" -o "$(TAILWIND)"; \
		chmod +x "$(TAILWIND)"; \
	fi

# Build minified CSS for production
css: download-tailwind
	@echo "Building production CSS..."
	$(TAILWIND) -c $(TAILWIND_CONFIG) -i $(CSS_INPUT) -o $(CSS_OUTPUT) --minify
	@echo "Built: $(CSS_OUTPUT)"
	@ls -lh $(CSS_OUTPUT)

# Watch mode for development
css-watch: download-tailwind
	@echo "Watching for changes..."
	$(TAILWIND) -c $(TAILWIND_CONFIG) -i $(CSS_INPUT) -o $(CSS_OUTPUT) --watch

# Build unminified CSS for debugging
css-dev: download-tailwind
	@echo "Building development CSS..."
	$(TAILWIND) -c $(TAILWIND_CONFIG) -i $(CSS_INPUT) -o $(CSS_OUTPUT)
	@echo "Built: $(CSS_OUTPUT)"

# Clean generated CSS
clean-css:
	rm -f $(CSS_OUTPUT)

# Run tests
test:
	cd py-kms && python3 -m pytest tests/ -v

# Run linter
lint:
	cd py-kms && python3 -m flake8 --max-line-length=120 pykms_WebGui.py

help:
	@echo "py-kms Development Commands"
	@echo ""
	@echo "CSS Build:"
	@echo "  make css        - Build minified CSS for production"
	@echo "  make css-watch  - Watch mode for development"
	@echo "  make css-dev    - Build unminified CSS for debugging"
	@echo "  make clean-css  - Remove generated CSS"
	@echo ""
	@echo "Development:"
	@echo "  make test       - Run tests"
	@echo "  make lint       - Run linter"
	@echo ""
	@echo "Requirements:"
	@echo "  - Tailwind CLI is auto-downloaded on first build"
	@echo "  - No Node.js required"
