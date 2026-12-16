TARGET = doh
OBJS = doh.o
LDLIBS = `curl-config --libs`
CFLAGS := $(CFLAGS) -W -Wall -pedantic -g `curl-config --cflags`
MANUAL = doh.1

BINDIR ?= /usr/bin
MANDIR ?= /usr/share/man

$(TARGET): $(OBJS)

test: $(TARGET)
	python3 test_proxy.py

install:
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 $(TARGET) $(DESTDIR)$(BINDIR)
	install -d $(DESTDIR)$(MANDIR)/man1
	install -m 0644 $(MANUAL) $(DESTDIR)$(MANDIR)/man1/

clean:
	rm -f $(OBJS) $(TARGET)
