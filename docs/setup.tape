# shared by the demo tapes (Source docs/setup.tape). throwaway copy + fake tracker, no network
Set Shell "bash"
Set FontSize 15
Set Width 1350
Set Padding 16
Set TypingSpeed 30ms
Set Theme "Catppuccin Mocha"
Hide
Type "R=$PWD; D=$(mktemp -d); cp -r jujurdongo.py config docs/demo_data.py $D; cd $D; $R/.venv/bin/python demo_data.py >/dev/null; ./jujurdongo.py --help >/dev/null; ./jujurdongo.py cluster >/dev/null; export PS1='$ '; clear"
Enter
Sleep 4s
Show
