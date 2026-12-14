.PHONY: all clean latexmk

# Default: Tectonic (brew install tectonic). It runs BibTeX itself
# (biblatex backend=bibtex), so no Biber is needed.
all:
	mkdir -p build
	tectonic --keep-intermediates --outdir build main.tex
	cp build/main.pdf bombyx-whitepaper.pdf

# Alternative with a full TeX Live installation.
latexmk:
	latexmk -xelatex -bibtex -outdir=build main.tex

clean:
	rm -rf build
