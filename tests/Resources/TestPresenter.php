<?php declare(strict_types=1);

namespace Tests\Resources;

use Nette;


/**
 * Presenter which can be checked without running it.
 */
abstract class TestPresenter extends Nette\Application\UI\Presenter
{
	public function withUser(Nette\Security\User $user): static
	{
		$this->injectPrimary(
			new Nette\Http\Request(new Nette\Http\UrlScript('http://localhost/')),
			new Nette\Http\Response,
			user: $user,
		);
		return $this;
	}


	/**
	 * Simulates a received signal, as Presenter::initGlobalParameters() does for parameter `do`.
	 */
	public function receiveSignal(string $do): static
	{
		$pos = strrpos($do, '-');
		$receiver = $pos === false ? '' : substr($do, 0, $pos);
		$signal = $pos === false ? $do : substr($do, $pos + 1);
		(function () use ($receiver, $signal): void {
			$this->signalReceiver = $receiver;
			$this->signal = $signal;
		})->bindTo($this, Nette\Application\UI\Presenter::class)();
		return $this;
	}
}
