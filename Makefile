.PHONY: build check install

PREFIX ?= /usr/local
BINDIR := $(DESTDIR)$(PREFIX)/bin
SHARE := $(DESTDIR)$(PREFIX)/share
LIB := $(DESTDIR)$(PREFIX)/lib
QT := Qt6Quick Qt6Gui Qt6Qml Qt6Core
LAYER_LIB := $(if $(wildcard /usr/include/LayerShellQt/Window.h),-lLayerShellQtInterface)
CARGO_TARGET_DIR ?= target
OUT := $(CARGO_TARGET_DIR)/release

build:
	cargo build --release --locked --workspace --target-dir '$(CARGO_TARGET_DIR)'
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++17 -fPIC -O2 zdr-agent/prompt/main.cpp -o '$(OUT)/zdr-prompt' $$(pkg-config --cflags --libs $(QT)) $(LAYER_LIB) $(LDFLAGS)
	mkdir -p '$(OUT)/zdr-enroll-build'
	/usr/lib/qt6/moc zdr-enroll/main.cpp -o '$(OUT)/zdr-enroll-build/main.moc'
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++17 -fPIC -O2 -I'$(OUT)/zdr-enroll-build' zdr-enroll/main.cpp -o '$(OUT)/zdr-enroll' $$(pkg-config --cflags --libs $(QT) Qt6DBus) $(LAYER_LIB) $(LDFLAGS)

check:
	cargo build --release --locked --bin zdrctl --target-dir '$(CARGO_TARGET_DIR)'
	cargo test --release --locked --workspace --target-dir '$(CARGO_TARGET_DIR)'
	dbus-run-session -- python scripts/test-unlock-session.py '$(OUT)/zdrctl'

install:
	install -Dm755 -t '$(BINDIR)' $(addprefix $(OUT)/,zdrd zdr-agent zdrctl zdr-enroll)
	install -Dm755 '$(OUT)/libpam_zdr.so' '$(LIB)/security/pam_zdr.so'
	install -Dm755 '$(OUT)/zdr-prompt' '$(LIB)/zdr/zdr-prompt'
	install -Dm644 -t '$(SHARE)/zdr' zdr-agent/prompt/zdr-prompt.qml zdr-enroll/zdr-enroll.qml
	install -Dm644 -t '$(SHARE)/applications' zdr-enroll/zdr-enroll.desktop
	install -Dm644 -t '$(SHARE)/polkit-1/actions' packaging/polkit/org.zdr.Authenticator.policy
	install -Dm644 -t '$(SHARE)/dbus-1/system.d' dbus-1/org.zdr.Authenticator.conf
	install -Dm644 -t '$(SHARE)/licenses/zdr' LICENSE
	install -Dm644 -t '$(SHARE)/doc/zdr' README.md
