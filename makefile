CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2 -pthread -I$(SRCDIR) -I$(INCDIR)
SRCDIR = src
INCDIR = include
BUILDDIR = build
TARGET = cpu_threat_detector

SOURCES = $(wildcard $(SRCDIR)/*.cpp) $(wildcard $(SRCDIR)/common/*.cpp)
GUI_SOURCES = $(wildcard $(SRCDIR)/gui/*.cpp)

# Add moc files
GUI_HEADERS = $(wildcard $(SRCDIR)/gui/*.h)
MOC_FILES = $(GUI_HEADERS:$(SRCDIR)/gui/%.h=$(BUILDDIR)/moc_%.cpp)

OBJECTS = $(SOURCES:$(SRCDIR)/%.cpp=$(BUILDDIR)/%.o)
GUI_OBJECTS = $(GUI_SOURCES:$(SRCDIR)/%.cpp=$(BUILDDIR)/%.o) $(MOC_FILES:$(BUILDDIR)/%.cpp=$(BUILDDIR)/%.o)

QT_CXXFLAGS = $(shell pkg-config --cflags Qt5Widgets Qt5Charts)
QT_LDFLAGS = $(shell pkg-config --libs Qt5Widgets Qt5Charts)

CXXFLAGS += $(QT_CXXFLAGS)
LDFLAGS += $(QT_LDFLAGS)

# Rule for moc
$(BUILDDIR)/moc_%.cpp: $(SRCDIR)/gui/%.h
	@mkdir -p $(dir $@)
	/usr/lib64/qt5/bin/moc $< -o $@

$(BUILDDIR)/%.o: $(SRCDIR)/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILDDIR)/%.o: $(BUILDDIR)/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(TARGET): $(OBJECTS) $(GUI_OBJECTS)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

.PHONY: all clean install

all: $(TARGET)

clean:
	rm -rf $(BUILDDIR) $(TARGET)

install: $(TARGET)
	cp $(TARGET) /usr/local/bin/